# SimCradle

> 把实体 SIM 卡安放在家里 NAS 上的个人远程蜂窝网关（Quectel EC20 + Asterisk + CallKit + WireGuard + Bark 双向异常监控）。

把一张实体 SIM 卡插进家里 **绿联 UGOS Pro / 通用 x86_64 NAS** 上的 **Quectel EC20** 4G 模组里，出门在外只带一部 **iPhone**（纯 5G / Wi-Fi / 锁屏杀后台），即可实现：

- **锁屏原生全屏来电振铃**（iOS CallKit + Groundwire 云端推送，VoLTE 双向高清语音）
- **统一双向收发短信**（所有短信通过 SIP `MESSAGE` 直进 **Groundwire** 聊天气泡并触发系统推送；**推送失败自动兜底 Bark**；亦附 `send_sms.py` CLI）
- **陌生来电实时识别**（内置离线 `phone.dat` **51 万+ 省市号段** + 常见客服/保险/平台热线白名单 + 360 在线标记（官方客服优先 + 标记人数门槛防误标）+ SQLite 缓存 + `1.2s` 硬超时兜底，锁屏同时显示 **`号码 + 识别标签`**）
- **Bark 自动兜底与多语言验证码助手**（默认 `BARK_SMS_MODE=fallback_only`：全部短信含验证码统一由 Groundwire 接收，iOS 可直接读取 Groundwire 通知中的验证码；仅在 SIP 推送失败时自动兜底推 Bark，并支持 **简繁中文 / 日文 / 英文** 及 `G-123456` / `123-456` / `123 456` 拆分码置顶与一键复制）
- **无公网 IP 友好 & 高负载防卡死**（容器内 WireGuard 隧道 + 国内便宜 VPS 纯 DNAT 保留真实 IP + cgroup v2 硬锁禁止 Swap）
- **异常监控 + 恢复通知**（NAS 宿主侧 `monitor/monitor.py` + VPS 侧 `vps/watchdog.py` 双向 deadman，模组/信号/隧道/短信投递/证书/fail2ban/磁盘异常与恢复推送到 Bark 独立分组「EC20 监控」）

> 本项目底层 4G 驱动基于并致谢上游开源项目 [`myleo1/asterisk-chan-quectel-lts`](https://github.com/myleo1/asterisk-chan-quectel-lts)，整体思路参考并致谢 [`myleo1/SimGo`](https://github.com/myleo1/SimGo)。

---

## 架构总览

```mermaid
flowchart LR
    SIM["实体 SIM 卡"] --> EC20["Quectel EC20 4G 模组\n(VoLTE / UAC 声卡 / ttyUSB3)"]
    EC20 --> NAS["家用 NAS (Docker: ec20-gateway)\nAsterisk 20 + chan_quectel\ncallerid.py (phone.dat + 360)\nnotify.py (Bark/WeCom/Feishu/TG)"]
    NAS <-->|"WireGuard UDP 51820\n3s Keepalive"| VPS["云服务器 VPS (¥99/年)\n纯 iptables DNAT\n保留真实客户端 IP"]
    VPS <-->|"SIP TLS 52060 + SRTP\n含 SIP MESSAGE 发短信"| GW["iPhone Groundwire\n(PushKit + CallKit)"]
    NAS -.->|"HTTPS 秒推"| Bark["iPhone Bark\n验证码置顶 + 一键复制"]
```

---

## 与上游 `myleo1/SimGo` 的主要差异

| 维度 | `myleo1/SimGo` | 本项目 (`SimCradle`) |
| :--- | :--- | :--- |
| **无公网 IP 方案** | 偏向公网 IP / DuckDNS 直连 | **容器内 WireGuard + 国内 VPS 纯 DNAT**，不污染宿主机路由，与 OpenClash 共存 |
| **商用 NAS 兼容** | 偏树莓派/通用 Linux | **免 `sudo`、免停宿主机 `ModemManager`**：URC 切至 `/dev/ttyUSB3` |
| **来电识别** | 无（仅透传号码） | **离线 `phone.dat` 省市库 + 常用热线 + 360 骚扰/企业标记 + SQLite 缓存**，显示 `号码 标签` |
| **短信与验证码** | TG / 企业微信 | 新增 **Bark 简繁日英多语言验证码提取**（含拆分码）+ `timeSensitive` + 一键纯数字复制 |
| **远程发短信** | 支持 | 支持 **Groundwire 原生 SIP `MESSAGE`** + `scripts/send_sms.py` |
| **高负载抗抖动** | 常规 Docker | **cgroup v2 `memory.swap.max=0` 硬锁禁止 Swap** + 128 MB 预留内存 + 高 CPU 权重 |
| **国内实战避坑** | 偏通用 | 完整记录**阿里云未备案域名 SNI 阻断**、VPC `-i eth0` DNAT、OpenClash TPROXY 绕过、`AT^DSCI=1` |

---

## 硬件与软件准备

1. **4G 模组**：Quectel **`EC20CEFAG-512-SGNS`**（Mini-PCIe 转 USB 带外壳 + 内置天线，三网通 VoLTE，约 ¥80–100）。
2. **延长线**：0.5m USB 2.0 延长线（建议将模组放到金属 NAS 机身外避免屏蔽信号）。
3. **NAS / Linux 主机**：支持 `/dev/ttyUSB*`、`snd-usb-audio` 和 `/dev/net/tun` 的主机（已实测绿联 UGOS Pro Debian 12 内核 `6.18.15`）。
4. **云服务器 VPS**：任意带公网 IPv4 的低配 VPS（如阿里云/腾讯云 ¥99/年 2C2G 3Mbps）。
5. **iPhone 客户端**：**Groundwire**（需**非国区** App Store 购买以启用 CallKit 系统级全屏来电，例如日区）+ **Bark**（免费）。

---

## 快速部署（5 步）

### 1. 准备 EC20 串口（免停宿主机 ModemManager，仅需一次）

插上 EC20 后，部分商用 NAS（如绿联 UGOS Pro）自带 `ModemManager` 会占用 `/dev/ttyUSB2`。向模组发送一条掉电保存的 AT 指令，将实时 URC 上报切换到 `/dev/ttyUSB3`：

```text
AT+QURCCFG="urcport","usbmodem"
```

### 2. 克隆仓库并生成配置

```bash
git clone https://github.com/huangkunbot/SimCradle.git
cd SimCradle
cp .env.example .env
# 编辑 .env，填入 VPS_PUBLIC_IP、LAN_NET、BARK_URL 等
chmod +x setup.sh
./setup.sh
```

`setup.sh` 会自动完成：
- 生成随机强 `SIP_PASSWORD`（若仍为 `CHANGE_ME`）
- 自动生成 WireGuard 密钥对（若本机已安装 `wg`）
- 渲染 `config/pjsip.conf`、`config/quectel.conf`、`config/extensions.conf`、`config/rtp.conf`、`scripts/notify.env`、`wg/wg0.conf`、`vps/wg0.conf`
- 自动下载离线号段库 `scripts/phone.dat`（来自 [`xluohome/phonedata`](https://github.com/xluohome/phonedata)）

### 3. 配置 VPS 端（WireGuard + 纯 DNAT）

1. 将生成的 `vps/wg0.conf` 和 `vps/setup_vps.sh` 上传到 VPS 同一目录，执行：
   ```bash
   sudo bash setup_vps.sh
   ```
2. 在云厂商控制台 **安全组入方向** 放行：
   - `TCP 52060`（SIP TLS 信令 & SIP `MESSAGE`）
   - `UDP 42077-42126`（SRTP 语音媒体）
   - `UDP 51820`（WireGuard 隧道）

> **旁路由 / OpenClash 用户**：若家里路由器开了透明代理，请在 OpenClash 之前对 **所有内网设备 → `VPS_PUBLIC_IP`** 添加 nftables 直连绕过规则，否则 `UDP 51820` / `TCP 52060` 会被劫持。

### 4. 在 NAS 上启动网关容器

```bash
docker compose up -d --build
```

检查运行状态：

```bash
docker exec ec20-gateway asterisk -rx "quectel show devices"
docker exec ec20-gateway ping -c 2 10.66.0.1
docker exec ec20-gateway fail2ban-client status asterisk
```

### 5. 配置 iPhone Groundwire

在 Groundwire 新建 SIP 账号（若修改了 `SIP_USER`，请同步修改 `config/extensions.conf` 中的 `1001`）：
- **Domain**：`<VPS_PUBLIC_IP>:52060`（国内未备案 VPS 强烈建议直接填公网 IP，避免 SNI 阻断）
- **Username**：`1001`
- **Password**：`config/pjsip.conf` 中的密码
- **Incoming Calls**：`Push Notifications`（需非国区 Groundwire 支持 CallKit）
- **Advanced Settings → Transport Protocol**：`tls (sip)`
- **Advanced Settings → Secure Calls → SDES**：`Incoming: Enabled`、`Outgoing: Required`

> **收发短信（统一在 Groundwire 对话框）**：
> - **手机端**：在 Groundwire 打开「Messages / 消息」统一收发全部短信含验证码（发给 `10086` 的 `CXLL` 和回复会落在同一个气泡里，复用 TLS `52060` 并走 Acrobits 云端推送提醒）。在默认 `BARK_SMS_MODE=fallback_only` 下，`MessageSend` 成功后不再重复推 Bark；仅在推送失败时自动兜底推 Bark（若兜底的是验证码短信，仍会触发标题置顶与下拉一键复制纯数字）。也可在 `.env` 中切换为 `otp_or_fallback|all|none`。
> - **命令行**：
>   ```bash
>   docker exec ec20-gateway /usr/bin/python3 /etc/asterisk/scripts/send_sms.py 10086 CXLL
>   ```

---

## 常见踩坑与实战经验（国内环境必看）

1. **阿里云/腾讯云国内节点未备案域名 SNI 阻断**：
   哪怕使用非标端口 `52060`，只要 TLS 握手携带未备案域名 SNI，云防火墙也会直接发 TCP RST 断开（`write:errno=104`）。**解决方案**：Groundwire 直接填公网 IP（不发 SNI），或使用已备案/海外 VPS；`setup.sh` 默认留空 `SIP_DOMAIN` 即为 IP 直连模式。
2. **云 VPC 网卡 DNAT 写法**：
   阿里云/腾讯云 ECS 的 `eth0` 上只有内网 IP（1:1 映射公网 IP），`iptables` 必须使用 `-i eth0` 匹配，不能写 `-d <公网IP>`；入站**不要**加 `MASQUERADE`，以便 Asterisk 和 Fail2ban 看到真实客户端 IP。
3. **`chan_quectel` 来电接通无声、线路卡在 `Ring`**：
   在 `myleo1/asterisk-chan-quectel-lts` 分支中，`resetquectel=yes` 实际发送的是 **`AT^DSCI=1`**（并非 `ATZ`），必须保持 `yes`，否则 Asterisk 收不到接通/挂断事件，UAC 声卡不会启动。
4. **SIM 卡存有本机号码导致来电直接挂断**：
   当 SIM 卡内写入本机号码时，`chan_quectel` 会把来电派发到 `incoming-mobile,+86...,1` 而非 `s,1`。本仓库 `extensions.conf` 已包含 `exten => _[+0-9].,1,Goto(s,1)`。
5. **8 GB 机械盘 NAS 跑 Immich/杀毒导致电话卡顿**：
   当宿主机负载飙高触发 Swap 时，Asterisk 内存页被换出到机械盘会引发拨号长时间 `Trying`。本仓库 `docker-compose.yml` 已默认配置 cgroup v2 `mem_limit: 384m` + `memswap_limit: 384m`（即 `memory.swap.max = 0`）+ `mem_reservation: 128m` + `cpu_shares: 2048` + `oom_score_adj: -500`。
6. **Bark 验证码复制方式**：
   由于 Bark 客户端设计，在 App 内「历史消息」里点复制固定复制整条消息；正确用法是在 **锁屏 / 顶部通知横幅 / 通知中心** 直接 **下拉或长按** 通知，才会触发 `copy` + `autoCopy=1` 只复制纯数字验证码。

---

## 可选：异常监控（Bark 告警）

网关自带双向 deadman 监控，异常与恢复都通过 **Bark 独立分组「EC20 监控」** 推送（与短信/来电通知分组分离，便于单独静音）。防抖设计：连续 2 次检查失败才告警、持续异常每 1 小时提醒、连续 3 次检查正常才推送「已恢复」（避免阈值抖动刷屏）。

| 侧 | 脚本 | 检查项 |
| :--- | :--- | :--- |
| **NAS 宿主**（用户级 systemd 循环，约 60s） | `monitor/monitor.py` | 容器存活/重启；**宿主负载/内存压力**（`load1 > max(8, 2×核数)`、`MemAvailable < 512 MB` 或 `PSI memory full avg10 ≥ 40%`）；**`docker exec` 批处理耗时 > 5s**（Immich 等后台任务拖慢网关的预警；`docker inspect` 超时单独告警，不再误报容器未运行）；模组状态（`GSM not registered` 等）、`Ring/Dialing/SMS` 长时间卡死、RSSI 过低；WireGuard 握手 + `ping 10.66.0.1`（**连续异常自动刷新 `wg0` 端口重连自愈，通话中跳过、5 分钟冷却**）；fail2ban 封禁数；TLS 证书有效期；`events.log` 新增 `sip=FAILED` / `LATE_SUCCESS` 延迟过长；VPS 公网 TCP 探测；`/volume1` `/volume2` 磁盘占用 |
| **VPS**（`/etc/cron.d` 每分钟） | `vps/watchdog.py` | WireGuard 最近握手超时（NAS 关机/断网/容器停止时由 VPS 侧告警）；隧道通但 `10.66.0.2:52060` TCP/TLS 探测失败（同时 ping `10.66.0.2` 区分隧道丢包/Asterisk 故障）；VPS 自身 `wg0` / `ip_forward` / DNAT 规则 / 磁盘 |

两侧互为盲区补位：NAS 侧断网或网关容器停止时由 VPS 侧告警；VPS 宕机时由 NAS 宿主侧 `vps_public` 告警（走家庭宽带，不依赖隧道）。

### 部署（NAS 宿主侧）

1. 复制 `monitor/monitor.py` 到 `<网关目录>/monitor/monitor.py`，并写入 `<网关目录>/monitor/monitor.env`（`setup.sh` 已自动生成）：
   ```ini
   VPS_PUBLIC_IP=<你的 VPS 公网 IP>
   VPS_PROBE_PORT=22
   ```
   `BARK_URL` 复用 `scripts/notify.env`，无需重复配置。
2. 以普通用户创建 `~/.config/systemd/user/ec20-monitor.service`：
   ```ini
   [Unit]
   Description=EC20 gateway host-side monitor loop
   After=network-online.target

   [Service]
   Type=simple
   ExecStart=/bin/sh -c 'while true; do /usr/bin/python3 <网关目录>/monitor/monitor.py; sleep 60; done'
   Restart=always
   RestartSec=30
   StandardOutput=null
   StandardError=journal

   [Install]
   WantedBy=default.target
   ```
   然后执行：
   ```bash
   loginctl enable-linger "$USER"        # 让用户级 systemd 在无人登录 / 重启后常驻
   systemctl --user daemon-reload
   systemctl --user enable --now ec20-monitor.service
   ```
   > 部分商用 NAS（如绿联 UGOS Pro）去掉了 `crontab` 的 setuid 位且无免密 sudo，普通用户无法写系统 crontab，因此用 user systemd + linger 常驻；若宿主机可直接用 crontab，写成每分钟执行 `python3 <网关目录>/monitor/monitor.py` 亦可。
3. 测试：`python3 <网关目录>/monitor/monitor.py --test-push` 应向 Bark「EC20 监控」分组推送一条测试消息。

### 部署（VPS 侧）

```bash
mkdir -p /opt/ec20-monitor
cp vps/watchdog.py /opt/ec20-monitor/watchdog.py
printf 'BARK_URL=%s\n' '<你的 Bark URL>' > /opt/ec20-monitor/bark.env
chmod 600 /opt/ec20-monitor/bark.env
python3 /opt/ec20-monitor/watchdog.py --self-test   # 查看隧道 / 52060 / VPS 自身检查结果
python3 /opt/ec20-monitor/watchdog.py --test-push   # 测试 Bark 推送
cat > /etc/cron.d/ec20-monitor <<'EOF'
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
* * * * * root /usr/bin/python3 /opt/ec20-monitor/watchdog.py >> /opt/ec20-monitor/cron.log 2>&1
EOF
```

> `bark.env` 可选键：`NAS_WG_IP`（默认 `10.66.0.2`）、`SIP_PORT`（默认 `52060`）、`RTP_PORT_RANGE`（默认 `42077:42126`）。

---

## 模块单独复用

- **来电识别**：`scripts/callerid.py` + `scripts/phone.dat` 可单独测试：
  ```bash
  python3 scripts/callerid.py --debug 13800138000
  ```
- **多语言验证码推送**：`scripts/notify.py` 独立支持 Bark / 企业微信 / 飞书 / Telegram。
- **异常监控**：`monitor/monitor.py`（NAS 宿主侧）与 `vps/watchdog.py`（VPS 侧）可单独部署，均支持 `--test-push` 自测，共用 Bark 独立分组「EC20 监控」。

---

## 安全与合规声明

- 请妥善保管 `.env`、`config/pjsip.conf`、`wg/`、`vps/wg0.conf`、`certs/` 与 `scripts/notify.env`，以上均已加入 `.gitignore`。
- **本项目仅供个人合法自用**（例如远程接收本人实体副卡的短信与来电）。严禁用于商业 VoIP 落地、群发垃圾短信或任何违反当地电信法规及运营商服务协议的用途，使用者需自行承担全部责任。

## License

[MIT](./LICENSE)
