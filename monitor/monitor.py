#!/usr/bin/env python3
"""EC20 gateway host-side monitor (runs on the NAS host, cron every minute).

Checks the ec20-gateway container (Quectel modem state / RSSI / WireGuard
tunnel / fail2ban / TLS cert) in a single docker exec batch, plus host-side
events.log (SIP delivery FAILED / LATE_SUCCESS), VPS public reachability and
disk usage.  Anomalies and recoveries are pushed to Bark (group "EC20 监控").

Deploy: /volume2/docker/ec20-gateway/monitor/monitor.py
Cron:   * * * * * /usr/bin/python3 /volume2/docker/ec20-gateway/monitor/monitor.py
"""
import argparse
import datetime
import fcntl
import json
import os
import re
import socket
import subprocess
import sys
import time
import traceback
import urllib.request

BASE_DIR = "/volume2/docker/ec20-gateway"
MONITOR_DIR = os.path.join(BASE_DIR, "monitor")
STATE_FILE = os.path.join(MONITOR_DIR, "state.json")
LOCK_FILE = os.path.join(MONITOR_DIR, "monitor.lock")
LOG_FILE = os.path.join(MONITOR_DIR, "monitor.log")
NOTIFY_ENV = os.path.join(BASE_DIR, "scripts", "notify.env")
MONITOR_ENV = os.path.join(MONITOR_DIR, "monitor.env")
EVENTS_LOG = os.path.join(BASE_DIR, "logs", "events.log")

DOCKER = "/usr/bin/docker"
CONTAINER = "ec20-gateway"
VPS_PROBE_PORT = 22
BARK_GROUP = "EC20 监控"
BARK_TIMEOUT = 8

FAIL_THRESHOLD = 2          # consecutive failures before alerting
ALERT_REMINDER = 3600       # re-alert interval while a problem persists
RECOVERY_OK_STREAK = 3      # consecutive OK checks required before pushing "recovered"
BUSY_ALERT_AFTER = 300      # Ring/Waiting/Dialing/SMS longer than this = stuck
WG_STALE_AFTER = 180        # wireguard latest-handshake age (keepalive 3s)
WG_HEAL_AFTER_FAILS = 2         # attempt auto-heal starting on the 2nd consecutive tunnel failure
WG_HEAL_COOLDOWN = 300          # minimum seconds between auto-heal attempts
WG_HEAL_TIMEOUT = 25            # docker exec timeout for wg0 heal sequence
RSSI_MIN = 8
CERT_MIN_DAYS = 14
F2B_BANNED_MAX = 20
DISK_MAX_PERCENT = 90.0
SMS_LATE_ALERT_AFTER = 120
DOCKER_INSPECT_TIMEOUT = 15
DOCKER_EXEC_TIMEOUT = 30
EXEC_SLOW_AFTER = 5.0           # docker exec batch round-trip; baseline ~0.3-0.6s, immich storm 6.5-17s
HOST_LOAD_MAX = 8.0             # load1 alert floor; effective = max(HOST_LOAD_MAX, ncpu * HOST_LOAD_PER_CPU)
HOST_LOAD_PER_CPU = 2.0
HOST_MEM_AVAILABLE_MIN_MB = 512
HOST_PSI_MEM_FULL_MAX = 40.0    # memory full avg10 (20-35% is normal bursty Immich thumbnailing)
EVENTS_READ_MAX_BYTES = 1048576
LOG_MAX_BYTES = 1048576

PROC_LOADAVG = "/proc/loadavg"
PROC_MEMINFO = "/proc/meminfo"
PROC_PRESSURE_MEMORY = "/proc/pressure/memory"

ABNORMAL_STATE_PREFIXES = ("GSM not re", "Not connec", "Not initia", "Stopped")
TRANSIENT_BUSY_STATES = {"Ring", "Waiting", "Dialing", "SMS"}

# Fixed column widths of `quectel show devices` (chan_quectel cli.c FORMAT2):
# ID %-12 | Group %-5 | State %-10 (truncated) | RSSI %-4 | Mode | Submode | Provider %-14 ...
QUECTEL_ID_SLICE = slice(0, 12)
QUECTEL_STATE_SLICE = slice(19, 29)
QUECTEL_RSSI_SLICE = slice(30, 34)
QUECTEL_PROVIDER_SLICE = slice(48, 62)

CONTAINER_SCRIPT = r'''
echo @@QUECTEL
timeout 8 asterisk -rx "quectel show devices" 2>&1
echo @@WG
timeout 5 wg show wg0 latest-handshakes 2>&1
echo @@PING
timeout 5 ping -c 1 -W 2 10.66.0.1 >/dev/null 2>&1; echo ping_rc=$?
echo @@F2B
timeout 8 fail2ban-client status asterisk 2>&1 | grep -E "Currently banned"
echo @@CERT
for f in /etc/letsencrypt/live/*/fullchain.pem; do timeout 5 openssl x509 -enddate -noout -in "$f" 2>&1; done
echo @@END
'''

SMS_FAILED_RE = re.compile(
    r"^\[(?P<ts>[^\]]+)\] \[SMS\] \[[^\]]+\] from=(?P<sender>\S+) \| sip=FAILED(?: \| (?P<body>.*))?$"
)
SMS_LATE_RE = re.compile(
    r"^\[(?P<ts>[^\]]+)\] \[SMS\] \[[^\]]+\] from=(?P<sender>\S+) \| sip=LATE_SUCCESS after (?P<secs>\d+)s"
)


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
    """Consecutive-failure alerting with cooldown / reminder / recovery push."""

    def __init__(self, state, bark_url, now):
        self.state = state
        self.state.setdefault("checks", {})
        self.state.setdefault("last_event", {})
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

    def event(self, event_id, title, body="", critical=False, cooldown=0):
        last = self.state["last_event"].get(event_id, 0)
        if cooldown and self.now - last < cooldown:
            return
        if self.emit(title, body, critical):
            self.state["last_event"][event_id] = self.now


def split_sections(text):
    sections = {}
    cur = None
    for line in text.splitlines():
        if line.startswith("@@"):
            cur = line[2:].strip()
            sections[cur] = []
        elif cur:
            sections[cur].append(line)
    return {k: "\n".join(v) for k, v in sections.items()}


def parse_quectel(text):
    for line in text.splitlines():
        if line[QUECTEL_ID_SLICE].strip() == "quectel0":
            state = line[QUECTEL_STATE_SLICE].strip()
            try:
                rssi = int(line[QUECTEL_RSSI_SLICE].strip())
            except ValueError:
                rssi = None
            provider = line[QUECTEL_PROVIDER_SLICE].strip()
            return {"state": state, "rssi": rssi, "provider": provider}
    return None


def parse_wg_age(text, now):
    ages = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[-1].isdigit():
            ts = int(parts[-1])
            if ts > 0:
                ages.append(max(0, now - ts))
    return min(ages) if ages else None


def parse_f2b_banned(text):
    m = re.search(r"Currently banned:\s*(\d+)", text)
    return int(m.group(1)) if m else None


def parse_cert_days(text, now):
    days = []
    now_utc = datetime.datetime.fromtimestamp(now, datetime.timezone.utc)
    for m in re.finditer(r"notAfter=(.+)", text):
        try:
            dt = datetime.datetime.strptime(m.group(1).strip(), "%b %d %H:%M:%S %Y %Z")
            dt = dt.replace(tzinfo=datetime.timezone.utc)
            days.append((dt - now_utc).total_seconds() / 86400.0)
        except Exception:
            continue
    return min(days) if days else None


def probe_tcp(host, port, timeout=3):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def disk_percent(path):
    st = os.statvfs(path)
    used = st.f_blocks - st.f_bfree
    avail = st.f_bavail
    total = used + avail
    return (used * 100.0 / total) if total else 0.0


def read_host_metrics():
    load1 = None
    try:
        with open(PROC_LOADAVG, "r", encoding="utf-8") as f:
            load1 = float(f.read().split()[0])
    except Exception:
        pass
    mem_available_mb = None
    try:
        with open(PROC_MEMINFO, "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    mem_available_mb = int(line.split()[1]) / 1024.0
                    break
    except Exception:
        pass
    psi_mem_full10 = None
    try:
        with open(PROC_PRESSURE_MEMORY, "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("full"):
                    m = re.search(r"avg10=([\d.]+)", line)
                    if m:
                        psi_mem_full10 = float(m.group(1))
                    break
    except Exception:
        pass
    return {
        "load1": load1,
        "mem_available_mb": mem_available_mb,
        "psi_mem_full10": psi_mem_full10,
    }


def fmt_metric(v, spec="{:.1f}"):
    return "N/A" if v is None else spec.format(v)


def scan_events(state):
    alerts = []
    try:
        size = os.path.getsize(EVENTS_LOG)
    except OSError:
        return alerts
    offset = state.get("events_offset")
    if not isinstance(offset, int) or offset < 0 or offset > size:
        state["events_offset"] = size
        return alerts
    if size == offset:
        return alerts
    with open(EVENTS_LOG, "rb") as f:
        f.seek(offset)
        raw = f.read(EVENTS_READ_MAX_BYTES)
    if not raw:
        return alerts
    text = raw.decode("utf-8", errors="replace")
    consumed = len(raw)
    if not text.endswith("\n"):
        cut = text.rfind("\n")
        if cut < 0:
            return alerts
        text = text[: cut + 1]
        consumed = len(text.encode("utf-8"))
    state["events_offset"] = offset + consumed
    for line in text.splitlines():
        m = SMS_FAILED_RE.match(line)
        if m:
            body = (m.group("body") or "").strip()
            snippet = body if len(body) <= 80 else body[:80] + "…"
            alerts.append(
                {
                    "kind": "failed",
                    "ts": m.group("ts"),
                    "sender": m.group("sender"),
                    "snippet": snippet,
                }
            )
            continue
        m = SMS_LATE_RE.match(line)
        if m:
            secs = int(m.group("secs"))
            if secs >= SMS_LATE_ALERT_AFTER:
                alerts.append(
                    {
                        "kind": "late",
                        "ts": m.group("ts"),
                        "sender": m.group("sender"),
                        "secs": secs,
                    }
                )
    return alerts


WG_HEAL_SCRIPT = r'''
old_port=$(wg show wg0 listen-port 2>/dev/null || echo unknown)
method=port_refresh
wg set wg0 listen-port 0
sleep 4
ping -c 2 -W 2 10.66.0.1 >/dev/null 2>&1
rc=$?
if [ "$rc" -ne 0 ]; then
  method=setconf
  wg setconf wg0 /etc/wireguard/wg0.conf && wg set wg0 listen-port 0
  sleep 4
  ping -c 2 -W 2 10.66.0.1 >/dev/null 2>&1
  rc=$?
fi
new_port=$(wg show wg0 listen-port 2>/dev/null || echo unknown)
echo "method=$method"
echo "old_port=$old_port"
echo "new_port=$new_port"
echo "ping_rc=$rc"
echo @@WG
wg show wg0 latest-handshakes 2>&1
'''


def parse_wg_heal_output(text, now):
    meta = {}
    wg_lines = []
    in_wg = False
    for line in text.splitlines():
        if line.strip() == "@@WG":
            in_wg = True
            continue
        if in_wg:
            wg_lines.append(line)
        elif "=" in line:
            k, v = line.split("=", 1)
            meta[k.strip()] = v.strip()
    new_ping_ok = meta.get("ping_rc") == "0"
    new_age = parse_wg_age("\n".join(wg_lines), now)
    healed = new_ping_ok and (new_age is not None and new_age <= WG_STALE_AFTER)
    method = meta.get("method", "unknown")
    old_port = meta.get("old_port", "?")
    new_port = meta.get("new_port", "?")
    age_str = "从未" if new_age is None else f"{new_age}s前"
    detail = f"method={method} port={old_port}->{new_port} ping={'OK' if new_ping_ok else 'FAIL'} handshake={age_str}"
    return healed, detail, new_age, new_ping_ok


def heal_wireguard(now):
    try:
        r = subprocess.run(
            [DOCKER, "exec", CONTAINER, "sh", "-c", WG_HEAL_SCRIPT],
            capture_output=True,
            text=True,
            timeout=WG_HEAL_TIMEOUT,
        )
        out = r.stdout or ""
        if "@@WG" not in out:
            err = (r.stderr or "").strip()[:200] or f"rc={r.returncode}"
            return False, f"exec异常: {err}", None, False
        return parse_wg_heal_output(out, now)
    except subprocess.TimeoutExpired:
        return False, f"docker exec 超时({WG_HEAL_TIMEOUT}s)", None, False
    except Exception as e:
        return False, str(e)[:200], None, False


def run_container_checks(book, state, now):
    container_running = False
    started_at = ""
    restart_count = -1
    inspect_err = None
    try:
        r = subprocess.run(
            [DOCKER, "inspect", "-f", "{{.State.Running}}|{{.State.StartedAt}}|{{.RestartCount}}", CONTAINER],
            capture_output=True,
            text=True,
            timeout=DOCKER_INSPECT_TIMEOUT,
        )
        if r.returncode != 0:
            err = (r.stderr or "").strip()[:200] or f"rc={r.returncode}"
            if "No such" not in err:
                inspect_err = err
        else:
            out = r.stdout.strip()
            if out:
                parts = out.split("|")
                container_running = parts[0] == "true"
                started_at = parts[1] if len(parts) > 1 else ""
                if len(parts) > 2 and parts[2].isdigit():
                    restart_count = int(parts[2])
            else:
                inspect_err = "docker inspect 输出为空"
    except subprocess.TimeoutExpired:
        inspect_err = f"docker inspect 超过 {DOCKER_INSPECT_TIMEOUT}s 未返回"
    except Exception as e:
        inspect_err = str(e)

    if inspect_err is not None:
        log(f"docker inspect error: {inspect_err}")
        book.check(
            "docker_inspect",
            False,
            name="docker inspect 响应",
            title="⚠️ docker inspect 超时/失败（NAS 宿主可能高负载）",
            body=f"{inspect_err}\n无法确认容器状态，本轮跳过容器内检查。\n时间: {now_str(now)}",
            critical=False,
        )
        return None
    book.check(
        "docker_inspect",
        True,
        name="docker inspect 响应",
        title="⚠️ docker inspect 超时/失败（NAS 宿主可能高负载）",
        critical=False,
    )

    book.check(
        "container",
        container_running,
        name="EC20 网关容器",
        title="⛔ EC20 网关容器未运行",
        body=f"docker inspect 显示 {CONTAINER} 不在运行状态，通话/短信/隧道均中断。\n时间: {now_str(now)}",
        critical=True,
    )
    if not container_running:
        return None

    prev_started = state.get("container_started_at")
    if prev_started and started_at and started_at != prev_started:
        book.event(
            "container_restart",
            "🔄 EC20 网关容器已重启",
            f"新启动时间: {started_at}\nRestartCount: {restart_count}",
            critical=False,
            cooldown=1800,
        )
    state["container_started_at"] = started_at

    sections = {}
    exec_err = None
    exec_elapsed = None
    t0 = time.monotonic()
    try:
        r = subprocess.run(
            [DOCKER, "exec", CONTAINER, "sh", "-c", CONTAINER_SCRIPT],
            capture_output=True,
            text=True,
            timeout=DOCKER_EXEC_TIMEOUT,
        )
        exec_elapsed = time.monotonic() - t0
        sections = split_sections(r.stdout)
        if r.returncode != 0 and not sections:
            exec_err = (r.stderr or "").strip()[:200] or f"rc={r.returncode}"
    except subprocess.TimeoutExpired:
        exec_elapsed = time.monotonic() - t0
        exec_err = f"docker exec 超过 {DOCKER_EXEC_TIMEOUT}s 未返回"
    except Exception as e:
        exec_elapsed = time.monotonic() - t0
        exec_err = str(e)

    book.check(
        "exec",
        exec_err is None,
        name="容器内健康检查",
        title="⚠️ EC20 容器内健康检查失败",
        body=f"{exec_err or '未知错误'}\n时间: {now_str(now)}",
        critical=False,
    )
    if exec_err is not None:
        return exec_elapsed

    book.check(
        "exec_slow",
        exec_elapsed <= EXEC_SLOW_AFTER,
        name="EC20 容器响应耗时",
        title=f"⚠️ EC20 容器响应变慢（docker exec {exec_elapsed:.1f}s）",
        body=(
            f"docker exec 健康检查批处理耗时 {exec_elapsed:.2f}s（阈值 {EXEC_SLOW_AFTER:.0f}s，正常约 0.2–0.6s）。\n"
            f"常见原因：NAS 宿主高负载/内存压力（如 Immich 缩略图或索引任务），可能拖累通话/短信延迟。\n"
            f"时间: {now_str(now)}"
        ),
        critical=False,
    )

    # --- modem state / RSSI ---
    q = parse_quectel(sections.get("QUECTEL", ""))
    if q is None:
        book.check(
            "modem_state",
            False,
            name="EC20 模组注册状态",
            title="⛔ EC20 模组状态读取失败",
            body=f"无法从 `quectel show devices` 输出解析到 quectel0 行。\n时间: {now_str(now)}",
            critical=True,
        )
    else:
        st = q["state"]
        abn = st.startswith(ABNORMAL_STATE_PREFIXES)
        book.check(
            "modem_state",
            not abn,
            name="EC20 模组注册状态",
            title=f"⛔ EC20 模组异常：{st}",
            body=f"State: {st}\nProvider: {q['provider']}\nRSSI: {q['rssi']}\n时间: {now_str(now)}",
            critical=True,
        )

        busy = state.setdefault("busy", {})
        if st in TRANSIENT_BUSY_STATES:
            if busy.get("state") != st:
                busy.update({"state": st, "since": now})
        else:
            busy.clear()
        stuck = bool(busy) and now - busy.get("since", now) >= BUSY_ALERT_AFTER
        dur = now - busy["since"] if busy else 0
        book.check(
            "modem_busy",
            not stuck,
            name="EC20 模组占用状态",
            title=f"⚠️ EC20 模组长时间处于 {st}（可能卡死）",
            body=f"状态 {st} 已持续 {dur} 秒（阈值 {BUSY_ALERT_AFTER}s）。\n若通话已结束仍久不释放，请检查 quectel show devices。\n时间: {now_str(now)}",
            critical=False,
        )

        rssi = q["rssi"]
        sig_ok = abn or (rssi is not None and rssi != 99 and rssi >= RSSI_MIN)
        book.check(
            "signal",
            sig_ok,
            name="EC20 信号强度",
            title=f"⚠️ EC20 信号弱（RSSI {rssi}）",
            body=f"Provider: {q['provider']}\nRSSI 阈值: {RSSI_MIN}（99 表示未知/无信号）\n时间: {now_str(now)}",
            critical=False,
        )

    # --- WireGuard tunnel ---
    wg_age = parse_wg_age(sections.get("WG", ""), now)
    m = re.search(r"ping_rc=(\d+)", sections.get("PING", ""))
    ping_ok = bool(m and m.group(1) == "0")
    tunnel_ok = (wg_age is not None and wg_age <= WG_STALE_AFTER) and ping_ok
    modem_free = (q is None) or (q["state"] == "Free")
    prev_fails = state.get("checks", {}).get("tunnel", {}).get("fails", 0)
    last_heal = state.get("last_wg_heal", 0)
    heal_note = ""
    if not tunnel_ok and (prev_fails + 1) >= WG_HEAL_AFTER_FAILS:
        if not modem_free:
            log(f"wg auto-heal skipped: modem state={q['state']}")
            heal_note = f"\n自动重连已跳过（模组状态: {q['state']}）"
        elif now - last_heal < WG_HEAL_COOLDOWN:
            log(f"wg auto-heal skipped: cooldown ({now - last_heal}s < {WG_HEAL_COOLDOWN}s)")
        else:
            state["last_wg_heal"] = now
            healed, detail, new_age, new_ping = heal_wireguard(now)
            log(f"wg auto-heal: healed={healed} {detail}")
            if healed:
                tunnel_ok = True
                wg_age = new_age
                ping_ok = new_ping
                book.event(
                    "wg_auto_heal",
                    "🔧 WireGuard 隧道已自动重连",
                    f"检测到 10.66.0.1 连续不可达，已自动刷新 wg0 端口并恢复连通。\n{detail}\n时间: {now_str(now)}",
                    critical=False,
                    cooldown=WG_HEAL_COOLDOWN,
                )
            else:
                heal_note = f"\n已尝试自动重连但仍失败（{detail}）"
    book.check(
        "tunnel",
        tunnel_ok,
        name="WireGuard 隧道（NAS→VPS）",
        title="⛔ WireGuard 隧道异常（10.66.0.1 不可达）",
        body=(
            f"最近握手: {('从未' if wg_age is None else str(wg_age) + ' 秒前')}\n"
            f"ping 10.66.0.1: {'OK' if ping_ok else 'FAIL'}"
            f"{heal_note}\n"
            f"时间: {now_str(now)}"
        ),
        critical=True,
    )

    # --- fail2ban ---
    banned = parse_f2b_banned(sections.get("F2B", ""))
    if banned is not None:
        book.check(
            "fail2ban",
            banned < F2B_BANNED_MAX,
            name="fail2ban 封禁数",
            title=f"⚠️ fail2ban 当前封禁 {banned} 个 IP",
            body=f"阈值 {F2B_BANNED_MAX}，请检查 /var/log/asterisk/security。\n时间: {now_str(now)}",
            critical=False,
        )

    # --- TLS cert ---
    days = parse_cert_days(sections.get("CERT", ""), now)
    if days is not None:
        book.check(
            "cert",
            days >= CERT_MIN_DAYS,
            name="EC20 TLS 证书有效期",
            title=f"⚠️ EC20 TLS 证书将在 {int(days)} 天后过期",
            body=f"阈值 {CERT_MIN_DAYS} 天，请检查容器内 certbot renew 是否正常。\n时间: {now_str(now)}",
            critical=False,
        )
    return exec_elapsed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--test-push", action="store_true", help="send a test Bark push and exit")
    args = ap.parse_args()

    os.makedirs(MONITOR_DIR, exist_ok=True)
    lock_f = open(LOCK_FILE, "w")
    try:
        fcntl.flock(lock_f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return 0

    cfg = load_env(NOTIFY_ENV)
    bark_url = cfg.get("BARK_URL", "").rstrip("/")
    if not bark_url:
        log("BARK_URL missing in notify.env; abort")
        return 1

    if args.test_push:
        ok = bark_push(
            bark_url,
            "🧪 EC20 监控已上线（NAS 宿主侧）",
            "测试推送：宿主侧 monitor.py → Bark 通道正常。",
            critical=False,
        )
        print("test push:", "OK" if ok else "FAILED")
        return 0 if ok else 1

    state = load_state()
    state.setdefault("checks", {})
    state.setdefault("last_event", {})
    now = int(time.time())
    book = AlertBook(state, bark_url, now)

    # container-dependent checks
    exec_elapsed = run_container_checks(book, state, now)

    # host-side: load / memory pressure (immich-style storms slow the gateway down)
    hm = read_host_metrics()
    ncpu = os.cpu_count() or 1
    load_max = max(HOST_LOAD_MAX, ncpu * HOST_LOAD_PER_CPU)
    load_bad = hm["load1"] is not None and hm["load1"] > load_max
    mem_bad = (
        hm["mem_available_mb"] is not None
        and hm["mem_available_mb"] < HOST_MEM_AVAILABLE_MIN_MB
    )
    psi_bad = (
        hm["psi_mem_full10"] is not None
        and hm["psi_mem_full10"] >= HOST_PSI_MEM_FULL_MAX
    )
    book.check(
        "host_load",
        not (load_bad or mem_bad or psi_bad),
        name="NAS 宿主负载/内存压力",
        title="⚠️ NAS 宿主负载过高，可能拖累 EC20",
        body=(
            f"load1: {fmt_metric(hm['load1'], '{:.2f}')}（阈值 {load_max:.0f}，{ncpu} 核）\n"
            f"MemAvailable: {fmt_metric(hm['mem_available_mb'], '{:.0f}')} MB（阈值 ≥ {HOST_MEM_AVAILABLE_MIN_MB} MB）\n"
            f"PSI memory full avg10: {fmt_metric(hm['psi_mem_full10'])}%（阈值 < {HOST_PSI_MEM_FULL_MAX:.0f}%）\n"
            f"通常由 Immich 等后台任务引起，可能拖累通话/短信延迟。\n时间: {now_str(now)}"
        ),
        critical=False,
    )

    # host-side: VPS public reachability (independent of the container tunnel)
    mcfg = load_env(MONITOR_ENV)
    vps_ip = mcfg.get("VPS_PUBLIC_IP", "").strip()
    if vps_ip:
        try:
            vps_port = int(mcfg.get("VPS_PROBE_PORT", "") or VPS_PROBE_PORT)
        except ValueError:
            vps_port = VPS_PROBE_PORT
        vps_ok = probe_tcp(vps_ip, vps_port)
        book.check(
            "vps_public",
            vps_ok,
            name="VPS 公网可达性",
            title=f"⛔ VPS 公网不可达（{vps_ip}:{vps_port} TCP 探测失败）",
            body=f"从 NAS 宿主经家庭宽带 TCP 探测失败；可能是 VPS 宕机、安全组变更或家庭宽带故障。\n时间: {now_str(now)}",
            critical=True,
        )

    # host-side: disk usage
    disk_issues = []
    for p in ("/volume1", "/volume2"):
        try:
            pct = disk_percent(p)
            if pct >= DISK_MAX_PERCENT:
                disk_issues.append(f"{p}: {pct:.0f}%")
        except OSError:
            pass
    book.check(
        "disk",
        not disk_issues,
        name="NAS 磁盘空间",
        title="⚠️ NAS 磁盘空间不足",
        body="\n".join(disk_issues) + f"\n阈值 {DISK_MAX_PERCENT:.0f}%\n时间: {now_str(now)}",
        critical=False,
    )

    # host-side: events.log delivery failures
    old_offset = state.get("events_offset")
    events = scan_events(state)
    if events:
        all_ok = True
        for ev in events:
            if ev["kind"] == "failed":
                ok = book.emit(
                    "⚠️ 短信 Groundwire 投递失败（Bark 已兜底）",
                    f"发件人: {ev['sender']}\n时间: {ev['ts']}\n内容: {ev['snippet']}",
                    critical=False,
                )
            else:
                ok = book.emit(
                    f"✅ 短信延迟 {ev['secs']}s 后补投成功",
                    f"发件人: {ev['sender']}\n原短信时间: {ev['ts']}",
                    critical=False,
                )
            if not ok:
                all_ok = False
        if not all_ok:
            state["events_offset"] = old_offset

    state["last_run"] = now
    save_state(state)
    log(
        f"run: container={'up' if state.get('checks', {}).get('container', {}).get('fails', 1) == 0 else 'DOWN'}"
        f" pushed={book.sent} offset={state.get('events_offset')}"
        f" exec={fmt_metric(exec_elapsed, '{:.2f}s')}"
        f" load1={fmt_metric(hm['load1'], '{:.2f}')}"
        f" avail={fmt_metric(hm['mem_available_mb'], '{:.0f}MB')}"
        f" psi_full10={fmt_metric(hm['psi_mem_full10'])}"
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        log("fatal:\n" + traceback.format_exc())
        sys.exit(1)
