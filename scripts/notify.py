#!/usr/bin/env python3
import base64
import datetime
import os
import re
import sys
import traceback

import requests

ENV_PATH = "/etc/asterisk/scripts/notify.env"
EVENTS_LOG = "/var/log/asterisk/events.log"
ERROR_LOG = "/var/log/asterisk/notify_error.log"
TIMEOUT = 8

OTP_KEYWORD_RE = re.compile(
    r"(?:验证码|驗證碼|校验码|校驗碼|动态码|動態碼|动态密码|動態密碼|确认码|確認碼|安全码|安全碼|"
    r"登录码|登入碼|随机码|隨機碼|认证码|認證碼|短信码|簡訊碼|一次性密码|一次性密碼|短信口令|安全口令|"
    r"認証コード|確認コード|認証番号|確認番号|ワンタイムパスワード|セキュリティコード|パスコード|"
    r"暗証番号|ログインコード|認証キー|確認キー|SMS認証|二段階認証|2段階認証|"
    r"verification\s*code|verify\s*code|security\s*code|confirmation\s*code|passcode|"
    r"one[-\s]?time(?:\s*(?:password|passcode|code))?|otp|pin\s*code|"
    r"auth(?:entication)?\s*code|login\s*code|sign[-\s]?in\s*code|access\s*code|2fa\s*code|"
    r"\bcode\b|\bpin\b)",
    re.I,
)
BAD_PREFIX_RE = re.compile(
    r"(?:尾号|致电|拨打|热线|详询|电话|联系|订单号?|单号|下4桁|末尾|お問合せ|TEL|call|order\s*#?|[$¥￥])[：:\s]*$",
    re.I,
)
BAD_SUFFIX_RE = re.compile(
    r"^(?:年|月|日|元|円|%|折|分間|時間|分钟|小时|秒|USD|JPY|CNY|\.\d)",
    re.I,
)
SERVICE_NUMS = {"10086", "10010", "10000", "10099", "95555", "95338", "12306", "12345", "96110", "11183"}
NUM_RE = re.compile(r"(?<!\d)(\d{3}[-\s]\d{3})(?!\d)(?!\s*-\s*\d)|(?<!\d)(\d{4,8})(?!\d)")


def extract_brand(text):
    if not text:
        return ""
    m = re.search(r"【([^】]{1,16})】", text)
    if not m:
        m = re.search(r"\[([^\]]{1,16})\]", text)
    if not m:
        m = re.search(r"『([^』]{1,16})』", text)
    return m.group(1).strip() if m else ""


def _normalize_otp_match(m):
    raw = m.group(1) or m.group(2) or ""
    return re.sub(r"[-\s]", "", raw)


def _is_valid_otp_candidate(text, start, end, num):
    prefix = text[max(0, start - 10):start]
    suffix = text[end:end + 6]
    # Reject phone-number segments like 03-1234-5678 / 123-456-7890 while allowing Google G-123456
    if re.search(r"\d[-\s]?$", prefix) and "-" in prefix[-2:]:
        return False
    if re.search(r"^\s*-\s*\d", suffix):
        return False
    if BAD_PREFIX_RE.search(prefix):
        return False
    if BAD_SUFFIX_RE.search(suffix):
        return False
    if num in SERVICE_NUMS:
        return False
    if len(num) == 4 and num.isdigit() and 2020 <= int(num) <= 2035:
        if suffix.startswith("年") or re.search(r"年|[-/]\d", suffix):
            return False
    return True


def extract_otp(text):
    if not text:
        return ""
    kw_matches = list(OTP_KEYWORD_RE.finditer(text))
    if not kw_matches:
        return ""

    # Priority 1: digits closely following keyword
    for kw in kw_matches:
        window_start = kw.end()
        window_end = min(len(text), window_start + 32)
        snippet = text[window_start:window_end]
        for m in NUM_RE.finditer(snippet):
            # Stop crossing sentence boundary into unrelated hotline clauses
            between = snippet[:m.start()]
            if re.search(r"[。！？；;]", between):
                break
            abs_start = window_start + m.start()
            abs_end = window_start + m.end()
            num = _normalize_otp_match(m)
            if _is_valid_otp_candidate(text, abs_start, abs_end, num):
                return num

    # Priority 2: digits closely preceding keyword
    for kw in kw_matches:
        window_start = max(0, kw.start() - 32)
        window_end = kw.start()
        snippet = text[window_start:window_end]
        candidates = list(NUM_RE.finditer(snippet))
        for m in reversed(candidates):
            between = snippet[m.end():]
            if re.search(r"[。！？；;]", between):
                break
            abs_start = window_start + m.start()
            abs_end = window_start + m.end()
            num = _normalize_otp_match(m)
            if _is_valid_otp_candidate(text, abs_start, abs_end, num):
                return num

    # Priority 3: standalone fallback across entire message (prefer 6-digit, then 4-digit)
    fallback = []
    for m in NUM_RE.finditer(text):
        num = _normalize_otp_match(m)
        if len(num) == 4 and 2020 <= int(num) <= 2035:
            continue
        if _is_valid_otp_candidate(text, m.start(), m.end(), num):
            rank = 0 if len(num) == 6 else (1 if len(num) == 4 else 2)
            fallback.append((rank, num))
    if fallback:
        fallback.sort(key=lambda x: x[0])
        return fallback[0][1]
    return ""


def load_env(path):
    cfg = {}
    if not os.path.exists(path):
        return cfg
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            cfg[k.strip()] = v.strip().strip('"').strip("'")
    return cfg


def log_error(msg):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(ERROR_LOG, "a", encoding="utf-8") as f:
        f.write(f"[{ts}] {msg}\n")


def append_event(ts, mode, device, sender, body):
    line = f"[{ts}] [{mode.upper()}] [{device}] from={sender}"
    if body:
        line += f" | {body}"
    with open(EVENTS_LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def main():
    mode = sys.argv[1].lower() if len(sys.argv) > 1 else "sms"
    sender = sys.argv[2] if len(sys.argv) > 2 else "unknown"
    payload_b64 = sys.argv[3] if len(sys.argv) > 3 else ""
    device = sys.argv[4] if len(sys.argv) > 4 else "quectel0"
    extra_arg = sys.argv[5].strip() if len(sys.argv) > 5 else ""

    text = ""
    if payload_b64:
        try:
            text = base64.b64decode(payload_b64).decode("utf-8", errors="replace")
        except Exception as e:
            log_error(f"base64 decode failed: {e}")
            text = f"<decode_error: {payload_b64}>"

    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if mode == "call":
        log_body = extra_arg
    elif mode == "sms" and extra_arg:
        log_body = f"sip={extra_arg} | {text}"
    else:
        log_body = text
    append_event(ts, mode, device, sender, log_body)

    if mode == "sms_out":
        return

    cfg = load_env(ENV_PATH)
    bark_sms_mode = cfg.get("BARK_SMS_MODE", "fallback_only").strip().lower()
    should_push_bark = True

    if mode == "call":
        cid_label = extra_arg
        if cid_label:
            title = f"📞 来电: {cid_label}"
            body = f"号码: {sender}\n识别: {cid_label}\n时间: {ts}"
        else:
            title = f"📞 来电提醒 ({device})"
            body = f"来电号码: {sender}\n时间: {ts}"
        bark_payload = {"title": title, "body": body, "group": "EC20"}
    else:
        sip_status = extra_arg
        body = text if text else "(空内容)"
        otp = extract_otp(text)
        brand = extract_brand(text)
        if otp:
            title = f"🔑 验证码 {otp} · {brand}" if brand else f"🔑 验证码 {otp} ({sender})"
            bark_payload = {
                "title": title,
                "body": body,
                "group": "EC20",
                "copy": otp,
                "autoCopy": "1",
                "level": "timeSensitive",
            }
        else:
            title = f"💬 新短信: {sender} ({device})"
            bark_payload = {"title": title, "body": body, "group": "EC20"}

        if bark_sms_mode == "none":
            should_push_bark = False
        elif bark_sms_mode == "all":
            should_push_bark = True
        elif bark_sms_mode == "otp_or_fallback":
            should_push_bark = bool(otp) or sip_status.upper() != "SUCCESS"
        else:
            # fallback_only (default): all SMS go to Groundwire; Bark only as backup when SIP MESSAGE fails
            should_push_bark = sip_status.upper() != "SUCCESS"

    sent = 0

    bark_url = cfg.get("BARK_URL", "").rstrip("/")
    if bark_url and should_push_bark:
        sent += 1
        try:
            resp = requests.post(
                bark_url,
                json=bark_payload,
                timeout=TIMEOUT,
            )
            resp.raise_for_status()
            print(f"Bark push OK: {resp.status_code} {resp.text}")
        except Exception:
            log_error("Bark push failed:\n" + traceback.format_exc())
    elif bark_url and mode == "sms" and not should_push_bark:
        sent += 1
        print("Skipped Bark push (delivered via SIP MESSAGE)")

    wecom_webhook = cfg.get("WECOM_WEBHOOK", "")
    if wecom_webhook:
        sent += 1
        try:
            resp = requests.post(
                wecom_webhook,
                json={
                    "msgtype": "text",
                    "text": {"content": f"{title}\n{body}"},
                },
                timeout=TIMEOUT,
            )
            resp.raise_for_status()
            print(f"WeCom push OK: {resp.status_code} {resp.text}")
        except Exception:
            log_error("WeCom push failed:\n" + traceback.format_exc())

    feishu_webhook = cfg.get("FEISHU_WEBHOOK", "")
    if feishu_webhook:
        sent += 1
        try:
            resp = requests.post(
                feishu_webhook,
                json={
                    "msg_type": "text",
                    "content": {"text": f"{title}\n{body}"},
                },
                timeout=TIMEOUT,
            )
            resp.raise_for_status()
            print(f"Feishu push OK: {resp.status_code} {resp.text}")
        except Exception:
            log_error("Feishu push failed:\n" + traceback.format_exc())

    tg_token = cfg.get("TG_BOT_TOKEN", "")
    tg_chat_id = cfg.get("TG_CHAT_ID", "")
    if tg_token and tg_chat_id:
        sent += 1
        try:
            resp = requests.post(
                f"https://api.telegram.org/bot{tg_token}/sendMessage",
                json={"chat_id": tg_chat_id, "text": f"{title}\n{body}"},
                timeout=TIMEOUT,
            )
            resp.raise_for_status()
            print(f"Telegram push OK: {resp.status_code} {resp.text}")
        except Exception:
            log_error("Telegram push failed:\n" + traceback.format_exc())

    if sent == 0:
        print(f"No push channels configured in {ENV_PATH}")


if __name__ == "__main__":
    main()
