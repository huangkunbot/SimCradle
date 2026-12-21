#!/usr/bin/env bash
set -euo pipefail

# 在 Debian 12 / Ubuntu 22.04+ 云服务器上以 root 运行
if [ ! -f ./wg0.conf ]; then
  echo "请先将 setup.sh 生成的 vps/wg0.conf 放到当前目录再执行本脚本" >&2
  exit 1
fi

apt-get update
apt-get install -y --no-install-recommends wireguard-tools iptables fail2ban tcpdump

echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-ec20-wg.conf
sysctl --system >/dev/null

# Debian 12 默认没有 auth.log，sshd jail 需指定 backend = systemd
cat > /etc/fail2ban/jail.local <<'EOF'
[sshd]
enabled = true
backend = systemd
EOF
systemctl enable --now fail2ban

# 检测默认出口网卡名称（若不是 eth0 自动替换）
EXT_IF=$(ip route | awk '/default/ {print $5; exit}')
sed "s|eth0|${EXT_IF:-eth0}|g" ./wg0.conf > /etc/wireguard/wg0.conf
chmod 600 /etc/wireguard/wg0.conf

systemctl enable --now wg-quick@wg0
wg show
echo ""
echo "[vps] WireGuard 服务端部署完成！请确认云厂商安全组已放行对应端口。"
