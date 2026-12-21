#!/usr/bin/env bash
set -euo pipefail

DOMAIN="${SIP_DOMAIN:-}"
VPS_IP="${VPS_PUBLIC_IP:-}"
LAN_NET="${LAN_NET:-192.168.1.0/24}"
WG_IP="${WG_NAS_IP:-10.66.0.2}/24"
WG_GW="${WG_VPS_IP:-10.66.0.1}"
WG_MTU="${WG_MTU:-1380}"

CERT_DIR="/etc/letsencrypt/live/active"
mkdir -p "${CERT_DIR}"

# 1. Obtain or generate TLS certificate over direct eth0 BEFORE changing default route
if [ -n "${DOMAIN}" ] && [ -s /etc/letsencrypt/cloudflare.ini ]; then
  DOMAIN_CERT="/etc/letsencrypt/live/${DOMAIN}/fullchain.pem"
  DOMAIN_KEY="/etc/letsencrypt/live/${DOMAIN}/privkey.pem"
  if [ ! -f "${DOMAIN_CERT}" ]; then
    echo "[entrypoint] Requesting Let's Encrypt certificate for ${DOMAIN}..."
    certbot certonly \
      --dns-cloudflare \
      --dns-cloudflare-credentials /etc/letsencrypt/cloudflare.ini \
      --dns-cloudflare-propagation-seconds 30 \
      -d "${DOMAIN}" \
      --non-interactive \
      --agree-tos \
      --register-unsafely-without-email
  fi
  ln -sf "${DOMAIN_CERT}" "${CERT_DIR}/fullchain.pem"
  ln -sf "${DOMAIN_KEY}" "${CERT_DIR}/privkey.pem"
elif [ -f "${CERT_DIR}/fullchain.pem" ] && [ -f "${CERT_DIR}/privkey.pem" ]; then
  echo "[entrypoint] Using existing TLS certificate in ${CERT_DIR}"
else
  CN_VAL="${DOMAIN:-${VPS_IP:-ec20-gateway}}"
  echo "[entrypoint] Generating self-signed TLS certificate for CN=${CN_VAL}..."
  openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -days 3650 \
    -keyout "${CERT_DIR}/privkey.pem" \
    -out "${CERT_DIR}/fullchain.pem" \
    -subj "/CN=${CN_VAL}"
fi

# 2. Bring up WireGuard interface and static routes (keep eth0 default until handshake succeeds)
if [ -n "${VPS_IP}" ] && [ -f /etc/wireguard/wg0.conf ]; then
  echo "[entrypoint] Configuring WireGuard tunnel..."
  DOCKER_GW=$(ip route | awk '/default/ {print $3; exit}')
  if [ -n "${DOCKER_GW}" ]; then
    ip route replace "${VPS_IP}/32" via "${DOCKER_GW}" dev eth0
    ip route replace "${LAN_NET}" via "${DOCKER_GW}" dev eth0
  fi

  ip link del wg0 2>/dev/null || true
  if ! ip link add dev wg0 type wireguard 2>/dev/null; then
    echo "[entrypoint] Kernel wireguard unavailable, falling back to wireguard-go"
    wireguard-go wg0
  fi
  wg setconf wg0 /etc/wireguard/wg0.conf
  ip address add "${WG_IP}" dev wg0
  ip link set mtu "${WG_MTU}" up dev wg0

  echo "[entrypoint] Checking WireGuard gateway ${WG_GW}..."
  WG_OK=0
  for i in $(seq 1 5); do
    if ping -c 1 -W 1 "${WG_GW}" >/dev/null 2>&1; then
      echo "[entrypoint] WireGuard tunnel is UP (attempt ${i})"
      ip route replace default via "${WG_GW}" dev wg0
      WG_OK=1
      break
    fi
    sleep 1
  done

  if [ "${WG_OK}" -ne 1 ]; then
    echo "[entrypoint] WARNING: ${WG_GW} unreachable yet; keeping eth0 default route and watching in background..."
    (
      while true; do
        if ping -c 1 -W 2 "${WG_GW}" >/dev/null 2>&1; then
          echo "[wg-watcher] WireGuard tunnel is UP! Switching default route to ${WG_GW} dev wg0"
          ip route replace default via "${WG_GW}" dev wg0
          break
        fi
        sleep 5
      done
    ) &
  fi
fi

# 3. Periodic Let's Encrypt renewal loop (only if domain certbot is configured)
if [ -n "${DOMAIN}" ] && [ -s /etc/letsencrypt/cloudflare.ini ]; then
  echo "[entrypoint] Starting certbot auto-renewal loop..."
  (
    while true; do
      sleep 43200
      certbot renew --quiet --deploy-hook "asterisk -rx 'module reload res_pjsip.so'" || true
    done
  ) &
fi

# 4. Prepare Asterisk log dirs & start Fail2ban
mkdir -p /var/log/asterisk/cdr-csv /var/run/fail2ban
touch /var/log/asterisk/security

if [ -f /etc/fail2ban/jail.d/asterisk.conf ]; then
  echo "[entrypoint] Starting fail2ban-server..."
  rm -f /var/run/fail2ban/fail2ban.pid /var/run/fail2ban/fail2ban.sock
  fail2ban-server -b || echo "[entrypoint] WARNING: fail2ban-server failed to start"
fi

echo "[entrypoint] Starting Asterisk..."
exec /usr/sbin/asterisk -f -vvv
