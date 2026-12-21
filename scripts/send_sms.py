#!/usr/bin/env python3
"""Safely send an outbound SMS through Asterisk chan_quectel."""
import datetime
import re
import subprocess
import sys

EVENTS_LOG = "/var/log/asterisk/events.log"


def usage():
    print("Usage: send_sms.py <dest_number> <message> [device=quectel0]", file=sys.stderr)
    print("Example: send_sms.py 10086 CXLL quectel0", file=sys.stderr)


def main():
    if len(sys.argv) < 3 or sys.argv[1] in ("-h", "--help"):
        usage()
        sys.exit(0 if len(sys.argv) >= 2 and sys.argv[1] in ("-h", "--help") else 1)

    raw_dest = sys.argv[1]
    dest = re.sub(r"[^0-9+]", "", raw_dest)
    message = sys.argv[2].replace("\r", " ").replace("\n", " ").strip()
    device = re.sub(r"[^A-Za-z0-9_-]", "", sys.argv[3]) if len(sys.argv) > 3 else "quectel0"

    if not dest:
        print("Error: invalid destination phone number", file=sys.stderr)
        sys.exit(2)
    if not message:
        print("Error: SMS message body is empty", file=sys.stderr)
        sys.exit(2)
    if not device:
        device = "quectel0"

    # Escape quotes/backslashes for Asterisk CLI parser (no shell invoked)
    escaped_msg = message.replace("\\", "\\\\").replace('"', '\\"')
    cmd = f'quectel sms {device} {dest} "{escaped_msg}"'
    res = subprocess.run(
        ["asterisk", "-rx", cmd],
        capture_output=True,
        text=True,
        timeout=15,
    )
    out = (res.stdout + res.stderr).strip()
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        with open(EVENTS_LOG, "a", encoding="utf-8") as f:
            f.write(f"[{ts}] [SMS_OUT] [{device}] to={dest} | {message} | rc={res.returncode}\n")
    except Exception:
        pass

    if out:
        print(out)
    sys.exit(res.returncode)


if __name__ == "__main__":
    main()
