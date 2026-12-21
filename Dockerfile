# ---- Build stage: compile chan_quectel ----
FROM ubuntu:24.04 AS builder

ARG APT_MIRROR=mirrors.aliyun.com
RUN sed -i "s|archive.ubuntu.com|${APT_MIRROR}|g; s|security.ubuntu.com|${APT_MIRROR}|g" /etc/apt/sources.list.d/ubuntu.sources \
    && apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    git \
    autoconf \
    automake \
    libtool \
    pkg-config \
    asterisk-dev \
    libsqlite3-dev \
    libasound2-dev \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 https://github.com/myleo1/asterisk-chan-quectel-lts.git /tmp/chan-quectel

WORKDIR /tmp/chan-quectel

RUN ./bootstrap

RUN MODULE_DIR="/usr/lib/$(dpkg-architecture -qDEB_HOST_MULTIARCH)/asterisk/modules" \
    && ASTERISK_VER=$(dpkg-query -W -f='${Version}' asterisk-dev | sed 's/.*://' | sed 's/~.*//') \
    && ./configure DESTDIR=${MODULE_DIR} --with-astversion=${ASTERISK_VER} \
    && make \
    && mkdir -p ${MODULE_DIR} \
    && make install \
    && cp ${MODULE_DIR}/chan_quectel.so /tmp/chan_quectel.so

# ---- Runtime stage ----
FROM ubuntu:24.04

ARG APT_MIRROR=mirrors.aliyun.com
RUN sed -i "s|archive.ubuntu.com|${APT_MIRROR}|g; s|security.ubuntu.com|${APT_MIRROR}|g" /etc/apt/sources.list.d/ubuntu.sources \
    && apt-get update && apt-get install -y --no-install-recommends \
    asterisk \
    ca-certificates \
    libasound2t64 \
    alsa-utils \
    libsqlite3-0 \
    python3 \
    python3-requests \
    wireguard-tools \
    wireguard-go \
    iproute2 \
    iputils-ping \
    iptables \
    certbot \
    python3-certbot-dns-cloudflare \
    fail2ban \
    openssl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /tmp/chan_quectel.so /tmp/chan_quectel.so
RUN cp /tmp/chan_quectel.so /usr/lib/x86_64-linux-gnu/asterisk/modules/chan_quectel.so && rm -f /tmp/chan_quectel.so

ENV TZ=Asia/Shanghai
RUN ln -snf /usr/share/zoneinfo/$TZ /etc/localtime && echo $TZ > /etc/timezone

RUN mkdir -p /etc/asterisk/scripts /var/log/asterisk/cdr-csv /var/lib/asterisk/smsdb /etc/wireguard /etc/letsencrypt /var/run/fail2ban

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
