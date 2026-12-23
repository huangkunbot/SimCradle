#!/usr/bin/env bash
set -euo pipefail

SKIP_PHONEDAT=0
for arg in "$@"; do
  if [ "$arg" = "--skip-phonedat" ]; then
    SKIP_PHONEDAT=1
  fi
done

if [ ! -f .env ]; then
  echo "[setup] 未找到 .env，正在从 .env.example 复制..."
  cp .env.example .env
  echo "[setup] 请先编辑 .env（至少填写 VPS_PUBLIC_IP、LAN_NET、BARK_URL 等），然后重新运行 ./setup.sh"
  exit 1
fi

set -a
# shellcheck disable=SC1091
source .env
set +a

rand_pass() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 18 | tr -dc 'A-Za-z0-9' | head -c 16
  else
    LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 16
  fi
}

gen_wg_keys() {
  if [ -n "${WG_VPS_PRIVKEY:-}" ] && [ -n "${WG_VPS_PUBKEY:-}" ] && [ -n "${WG_NAS_PRIVKEY:-}" ] && [ -n "${WG_NAS_PUBKEY:-}" ] && [ -n "${WG_PSK:-}" ]; then
    return 0
  fi
  if command -v wg >/dev/null 2>&1; then
    echo "[setup] 正在自动生成 WireGuard 密钥对..."
    WG_VPS_PRIVKEY=$(wg genkey)
    WG_VPS_PUBKEY=$(printf '%s' "${WG_VPS_PRIVKEY}" | wg pubkey)
    WG_NAS_PRIVKEY=$(wg genkey)
    WG_NAS_PUBKEY=$(printf '%s' "${WG_NAS_PRIVKEY}" | wg pubkey)
    WG_PSK=$(wg genpsk)
  else
    echo "[setup] 未检测到 wg 命令，使用占位密钥（请安装 wireguard-tools 后重新运行 ./setup.sh，或在 .env 中手动填入密钥）"
    WG_VPS_PRIVKEY="${WG_VPS_PRIVKEY:-REPLACE_WITH_VPS_PRIVATE_KEY}"
    WG_VPS_PUBKEY="${WG_VPS_PUBKEY:-REPLACE_WITH_VPS_PUBLIC_KEY}"
    WG_NAS_PRIVKEY="${WG_NAS_PRIVKEY:-REPLACE_WITH_NAS_PRIVATE_KEY}"
    WG_NAS_PUBKEY="${WG_NAS_PUBKEY:-REPLACE_WITH_NAS_PUBLIC_KEY}"
    WG_PSK="${WG_PSK:-REPLACE_WITH_WG_PRESHARED_KEY}"
  fi
}

if [ "${SIP_PASSWORD:-CHANGE_ME}" = "CHANGE_ME" ] || [ -z "${SIP_PASSWORD:-}" ]; then
  SIP_PASSWORD=$(rand_pass)
  echo "[setup] 已自动生成随机 SIP 密码（请保存）：${SIP_PASSWORD}"
fi

gen_wg_keys

mkdir -p wg vps certs logs smsdb config scripts monitor

# Render config/pjsip.conf
sed \
  -e "s|__VPS_PUBLIC_IP__|${VPS_PUBLIC_IP}|g" \
  -e "s|__SIP_TLS_PORT__|${SIP_TLS_PORT:-52060}|g" \
  -e "s|__WG_SUBNET__|${WG_SUBNET:-10.66.0.0/24}|g" \
  -e "s|__SIP_USER__|${SIP_USER:-1001}|g" \
  -e "s|__SIP_PASSWORD__|${SIP_PASSWORD}|g" \
  config/pjsip.conf.tmpl > config/pjsip.conf

# Render config/quectel.conf
sed \
  -e "s|__EC20_DATA_PORT__|${EC20_DATA_PORT:-/dev/ttyUSB3}|g" \
  -e "s|__EC20_ALSA_DEV__|${EC20_ALSA_DEV:-hw:CARD=Android,DEV=0}|g" \
  config/quectel.conf.tmpl > config/quectel.conf

# Render config/extensions.conf
sed \
  -e "s|__VPS_PUBLIC_IP__|${VPS_PUBLIC_IP}|g" \
  -e "s|__SIP_USER__|${SIP_USER:-1001}|g" \
  config/extensions.conf.tmpl > config/extensions.conf

# Render config/rtp.conf
cat > config/rtp.conf <<EOF
[general]
rtpstart=${RTP_START:-42077}
rtpend=${RTP_END:-42126}
EOF

# Render scripts/notify.env
cat > scripts/notify.env <<EOF
BARK_URL=${BARK_URL:-}
BARK_SMS_MODE=${BARK_SMS_MODE:-fallback_only}
WECOM_WEBHOOK=${WECOM_WEBHOOK:-}
FEISHU_WEBHOOK=${FEISHU_WEBHOOK:-}
TG_BOT_TOKEN=${TG_BOT_TOKEN:-}
TG_CHAT_ID=${TG_CHAT_ID:-}
EOF
chmod 600 scripts/notify.env

# Render monitor/monitor.env (host-side monitor config; BARK_URL comes from scripts/notify.env)
cat > monitor/monitor.env <<EOF
VPS_PUBLIC_IP=${VPS_PUBLIC_IP}
VPS_PROBE_PORT=${VPS_PROBE_PORT:-22}
EOF

# Render wg/wg0.conf (NAS container)
cat > wg/wg0.conf <<EOF
[Interface]
PrivateKey = ${WG_NAS_PRIVKEY}

[Peer]
PublicKey = ${WG_VPS_PUBKEY}
PresharedKey = ${WG_PSK}
Endpoint = ${VPS_PUBLIC_IP}:${WG_PORT:-51820}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = ${WG_KEEPALIVE:-15}
EOF
chmod 600 wg/wg0.conf

# Render vps/wg0.conf (copy to VPS /etc/wireguard/wg0.conf)
sed \
  -e "s|__WG_VPS_PRIVKEY__|${WG_VPS_PRIVKEY}|g" \
  -e "s|__WG_VPS_IP__|${WG_VPS_IP:-10.66.0.1}|g" \
  -e "s|__WG_NAS_IP__|${WG_NAS_IP:-10.66.0.2}|g" \
  -e "s|__WG_PORT__|${WG_PORT:-51820}|g" \
  -e "s|__WG_MTU__|${WG_MTU:-1380}|g" \
  -e "s|__SIP_TLS_PORT__|${SIP_TLS_PORT:-52060}|g" \
  -e "s|__RTP_START__|${RTP_START:-42077}|g" \
  -e "s|__RTP_END__|${RTP_END:-42126}|g" \
  -e "s|__WG_NAS_PUBKEY__|${WG_NAS_PUBKEY}|g" \
  -e "s|__WG_PSK__|${WG_PSK}|g" \
  vps/wg0.conf.tmpl > vps/wg0.conf
chmod 600 vps/wg0.conf

# Render certs/cloudflare.ini if token provided
if [ -n "${CF_DNS_API_TOKEN:-}" ]; then
  cat > certs/cloudflare.ini <<EOF
dns_cloudflare_api_token = ${CF_DNS_API_TOKEN}
EOF
  chmod 600 certs/cloudflare.ini
fi

chmod +x entrypoint.sh vps/setup_vps.sh scripts/*.py monitor/monitor.py vps/watchdog.py

# Download offline phone.dat database
if [ "${SKIP_PHONEDAT}" -ne 1 ] && [ ! -f scripts/phone.dat ]; then
  echo "[setup] 正在下载离线号段库 phone.dat（来自 xluohome/phonedata）..."
  curl -fsSL --max-time 30 -o scripts/phone.dat \
    https://raw.githubusercontent.com/xluohome/phonedata/master/phone.dat || \
    echo "[setup] WARNING: phone.dat 下载失败，请稍后手动放到 scripts/phone.dat（不影响启动，自动回退到在线接口）"
fi

echo ""
echo "[setup] 配置生成完成！接下来："
echo "  1. 将 vps/wg0.conf 和 vps/setup_vps.sh 上传到你的 VPS 并执行：sudo bash setup_vps.sh"
echo "  2. 在 VPS 云安全组放行：TCP ${SIP_TLS_PORT:-52060}、UDP ${RTP_START:-42077}-${RTP_END:-42126}、UDP ${WG_PORT:-51820}"
echo "  3. 若家里路由器有 OpenClash/旁路由，请将 VPS IP ${VPS_PUBLIC_IP} 加入直连绕过"
echo "  4. 在 NAS 上运行：docker compose up -d --build"
echo "  5. Groundwire 填写：Domain=${VPS_PUBLIC_IP}:${SIP_TLS_PORT:-52060}, Username=${SIP_USER:-1001}, Password=<见 config/pjsip.conf>, Transport=tls (sip), SDES=Required"
echo "  6. （可选）开启异常监控（Bark 告警）：见 README「可选：异常监控（Bark 告警）」"
