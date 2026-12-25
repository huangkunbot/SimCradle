#!/usr/bin/env python3
"""EC20 gateway VPS-side watchdog (runs on the VPS, cron every minute).

Covers what the NAS-side monitor cannot report about itself:
  1. tunnel   - WireGuard latest-handshake goes stale => NAS/gateway unreachable
  2. sip_port - tunnel is up but 10.66.0.2:52060 TCP/TLS probe fails
                => container / Asterisk broken
  3. vps_self - wg0 iface / ip_forward / iptables DNAT rules / disk
Anomalies and recoveries are pushed to Bark (group "EC20 监控").

Deploy: /opt/ec20-monitor/watchdog.py  (Bark URL in /opt/ec20-monitor/bark.env, chmod 600)
Cron:   * * * * * root /usr/bin/python3 /opt/ec20-monitor/watchdog.py
"""
import argparse
import datetime
import fcntl
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import traceback
import urllib.request

BASE_DIR = "/opt/ec20-monitor"
STATE_FILE = os.path.join(BASE_DIR, "state.json")
LOCK_FILE = os.path.join(BASE_DIR, "watchdog.lock")
LOG_FILE = os.path.join(BASE_DIR, "watchdog.log")
ENV_FILE = os.path.join(BASE_DIR, "bark.env")

WG_IFACE = "wg0"
NAS_WG_IP = "10.66.0.2"
SIP_PORT = 52060
RTP_PORT_RANGE = "42077:42126"
BARK_GROUP = "EC20 监控"
BARK_TIMEOUT = 8

FAIL_THRESHOLD = 2
ALERT_REMINDER = 3600
RECOVERY_OK_STREAK = 3      # consecutive OK checks required before pushing "recovered"
WG_STALE_AFTER = 180        # NAS sends a keepalive every 3s
DISK_MAX_PERCENT = 90.0
LOG_MAX_BYTES = 1048576


def now_str(ts=None):
    return datetime.datetime.fromtimestamp(ts or time.time()).strftime("%Y-%m-%d %H:%M:%S")


def log(msg):
    try:
        if os.path.exists(LOG_FILE) and os.path.getsize(LOG_FILE) > LOG_MAX_BYTES:
            with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()[-300:]
            with open(LOG_FILE, "w", encoding="utf-8") as f:
                f.writelines(lines)
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(f"[{now_str()}] {msg}\n")
    except Exception:
        pass


def load_env(path):
    cfg = {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return cfg


def bark_push(bark_url, title, body, critical=False):
    payload = {"title": title, "body": body, "group": BARK_GROUP}
    if critical:
        payload["level"] = "timeSensitive"
    req = urllib.request.Request(
        bark_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=BARK_TIMEOUT) as resp:
            raw = resp.read(200).decode("utf-8", errors="replace")
            log(f"bark ok: {title} -> {resp.status} {raw[:100]}")
            return True
    except Exception as e:
        log(f"bark FAILED: {title}: {e}")
        return False


def load_state():
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_state(state):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=1, sort_keys=True)
    os.replace(tmp, STATE_FILE)


class AlertBook:
    def __init__(self, state, bark_url, now):
        self.state = state
        self.state.setdefault("checks", {})
        self.bark_url = bark_url
        self.now = now
        self.sent = 0

    def emit(self, title, body="", critical=False):
        if bark_push(self.bark_url, title, body, critical):
            self.sent += 1
            return True
        return False

    def check(self, check_id, ok, name, title="", body="", critical=True):
        c = self.state["checks"].setdefault(
            check_id, {"fails": 0, "alerted": False, "last_alert": 0, "ok_streak": 0}
        )
        if ok:
            c["fails"] = 0
            if c.get("alerted"):
                c["ok_streak"] = c.get("ok_streak", 0) + 1
                if c["ok_streak"] >= RECOVERY_OK_STREAK:
                    if self.emit(f"✅ 已恢复：{name}", f"恢复时间: {now_str(self.now)}"):
                        c["alerted"] = False
                        c["last_alert"] = 0
                        c["ok_streak"] = 0
            else:
                c["ok_streak"] = 0
            return
        c["ok_streak"] = 0
        c["fails"] = c.get("fails", 0) + 1
        if c["fails"] < FAIL_THRESHOLD:
            return
        if not c.get("alerted"):
            if self.emit(title, body, critical):
                c["alerted"] = True
                c["last_alert"] = self.now
        elif self.now - c.get("last_alert", 0) >= ALERT_REMINDER:
            if self.emit(f"（仍未恢复）{title}", body, critical):
                c["last_alert"] = self.now


def probe_tunnel(now):
    try:
        r = subprocess.run(
            ["wg", "show", WG_IFACE, "latest-handshakes"],
            capture_output=True,
            text=True,
            timeout=8,
        )
    except Exception as e:
        return False, f"wg show 执行失败: {e}"
    if r.returncode != 0:
        return False, f"wg show {WG_IFACE} 失败: {(r.stderr or r.stdout).strip()[:120]}"
    ages = []
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[-1].isdigit():
            ts = int(parts[-1])
            if ts > 0:
                ages.append(max(0, now - ts))
    if not ages:
        return False, "wg0 尚未与 NAS 完成过握手"
    age = min(ages)
    if age > WG_STALE_AFTER:
        return False, f"最近握手在 {age} 秒前（阈值 {WG_STALE_AFTER}s）"
    return True, f"最近握手 {age} 秒前"


def probe_ping(host, timeout=2):
    try:
        r = subprocess.run(
            ["ping", "-c", "1", "-W", str(timeout), host],
            capture_output=True,
            text=True,
            timeout=timeout + 2,
        )
        return r.returncode == 0
    except Exception:
        return False


def probe_sip(nas_ip, sip_port):
    """Returns (ok, kind, detail); kind in ok|tcp_fail|tls_fail."""
    try:
        sock = socket.create_connection((nas_ip, sip_port), timeout=4)
    except OSError as e:
        return False, "tcp_fail", f"TCP 连接 {nas_ip}:{sip_port} 失败: {e}"
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sock.settimeout(5)
        with ctx.wrap_socket(sock, server_hostname=None) as tls:
            ver = tls.version()
        return True, "ok", f"TLS 握手成功 ({ver})"
    except Exception as e:
        return False, "tls_fail", f"TCP 连通但 TLS 握手失败: {e}"
    finally:
        try:
            sock.close()
        except Exception:
            pass


def check_self(nas_wg_ip, sip_port, rtp_range):
    issues = []
    if not os.path.exists(f"/sys/class/net/{WG_IFACE}"):
        issues.append(f"{WG_IFACE} 接口不存在")
    try:
        with open("/proc/sys/net/ipv4/ip_forward", "r", encoding="utf-8") as f:
            fwd = f.read().strip()
        if fwd != "1":
            issues.append(f"ip_forward={fwd}（应为 1）")
    except OSError as e:
        issues.append(f"读取 ip_forward 失败: {e}")
    try:
        r = subprocess.run(
            ["iptables", "-t", "nat", "-S", "PREROUTING"],
            capture_output=True,
            text=True,
            timeout=8,
        )
        if r.returncode != 0:
            issues.append("iptables -t nat -S PREROUTING 执行失败")
        else:
            rules = r.stdout
            if f"--dport {sip_port}" not in rules or f"--to-destination {nas_wg_ip}:{sip_port}" not in rules:
                issues.append(f"缺少 TCP {sip_port} DNAT 规则")
            if rtp_range not in rules:
                issues.append(f"缺少 SRTP {rtp_range} DNAT 规则")
    except Exception as e:
        issues.append(f"iptables 检查失败: {e}")
    try:
        st = os.statvfs("/")
        used = st.f_blocks - st.f_bfree
        avail = st.f_bavail
        total = used + avail
        pct = (used * 100.0 / total) if total else 0.0
        if pct >= DISK_MAX_PERCENT:
            issues.append(f"磁盘 / 已用 {pct:.0f}%")
    except OSError as e:
        issues.append(f"磁盘检查失败: {e}")
    return issues


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--test-push", action="store_true", help="send a test Bark push and exit")
    ap.add_argument("--self-test", action="store_true", help="print check results, no state change / no push")
    args = ap.parse_args()

    os.makedirs(BASE_DIR, exist_ok=True)
    cfg = load_env(ENV_FILE)
    bark_url = cfg.get("BARK_URL", "").rstrip("/")
    nas_wg_ip = cfg.get("NAS_WG_IP", "").strip() or NAS_WG_IP
    try:
        sip_port = int(cfg.get("SIP_PORT", "") or SIP_PORT)
    except ValueError:
        sip_port = SIP_PORT
    rtp_range = cfg.get("RTP_PORT_RANGE", "").strip() or RTP_PORT_RANGE

    now = int(time.time())
    tunnel_ok, tunnel_detail = probe_tunnel(now)

    if args.self_test:
        print(f"tunnel_ok={tunnel_ok} detail={tunnel_detail}")
        if tunnel_ok:
            sip_ok, kind, sip_detail = probe_sip(nas_wg_ip, sip_port)
            print(f"sip_ok={sip_ok} kind={kind} detail={sip_detail}")
        issues = check_self(nas_wg_ip, sip_port, rtp_range)
        print(f"self_issues={issues or 'none'}")
        print(f"bark_configured={bool(bark_url)}")
        return 0

    if not bark_url:
        log("BARK_URL missing in bark.env; abort")
        return 1

    if args.test_push:
        ok = bark_push(
            bark_url,
            "🧪 EC20 监控已上线（VPS 侧）",
            "测试推送：VPS watchdog.py → Bark 通道正常。",
            critical=False,
        )
        print("test push:", "OK" if ok else "FAILED")
        return 0 if ok else 1

    lock_f = open(LOCK_FILE, "w")
    try:
        fcntl.flock(lock_f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return 0

    state = load_state()
    state.setdefault("checks", {})
    book = AlertBook(state, bark_url, now)

    book.check(
        "tunnel",
        tunnel_ok,
        name="EC20 网关隧道连通（NAS 在线）",
        title="⛔ EC20 网关失联：WireGuard 隧道无握手",
        body=(
            f"{tunnel_detail}\n"
            "可能是 NAS 关机/断网或 ec20-gateway 容器停止（NAS 侧无网时告警只能由 VPS 发出）。\n"
            f"时间: {now_str(now)}"
        ),
        critical=True,
    )

    sip_ok = None
    kind = "skipped"
    sip_detail = ""
    ping_ok = None
    if tunnel_ok:
        sip_ok, kind, sip_detail = probe_sip(nas_wg_ip, sip_port)
        if sip_ok:
            book.check("sip_port", True, name="SIP 52060 服务")
        elif kind == "tcp_fail":
            ping_ok = probe_ping(nas_wg_ip)
            if ping_ok:
                title = "⛔ 隧道通但 SIP 52060 不可达（容器/Asterisk 异常）"
                extra = f"VPS ping {nas_wg_ip}: 通"
            else:
                title = "⛔ EC20 隧道丢包/中断：ping 与 SIP 52060 均失败"
                extra = f"VPS ping {nas_wg_ip}: 失败（优先排查 WireGuard/NAT/主路由）"
            book.check(
                "sip_port",
                False,
                name="SIP 52060 服务",
                title=title,
                body=f"{sip_detail}\n{extra}\n时间: {now_str(now)}",
                critical=True,
            )
        else:
            book.check(
                "sip_port",
                False,
                name="SIP 52060 服务",
                title="⚠️ SIP 52060 TCP 通但 TLS 握手失败",
                body=f"{sip_detail}\n时间: {now_str(now)}",
                critical=False,
            )

    issues = check_self(nas_wg_ip, sip_port, rtp_range)
    book.check(
        "vps_self",
        not issues,
        name="VPS 自身状态（wg0/ip_forward/DNAT/磁盘）",
        title="⚠️ VPS 自身异常",
        body="\n".join(issues) + f"\n时间: {now_str(now)}",
        critical=False,
    )

    state["last_run"] = now
    save_state(state)
    sip_status = "skipped" if not tunnel_ok else ("ok" if sip_ok else kind)
    log(f"run: tunnel_ok={tunnel_ok} sip={sip_status} pushed={book.sent}")
    if not tunnel_ok or (tunnel_ok and not sip_ok):
        log(f"check: tunnel=({tunnel_detail}) sip=({sip_detail}) ping_ok={ping_ok}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        log("fatal:\n" + traceback.format_exc())
        sys.exit(1)
