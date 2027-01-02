# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
FROM python:3.12-slim@sha256:4840d514c583a4d3d8cad3940e68dee6f0f6f3635c12fcd0a3d74c21a5b93a54
LABEL org.opencontainers.image.source="https://github.com/vmd1-lab/tunnel-gateway" \
      org.opencontainers.image.description="Homelab tunnel agent: Tailscale first, WebSocket-over-TLS fallback"
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
ARG TARGETARCH
ARG TS_VERSION=1.104.5
ARG WS_VERSION=11.1.0
# Checksums are for linux/amd64 and linux/arm64; bump them with the versions.
ARG TS_SHA256_amd64=720cbbccbfc03d8b55df72afc19e5a72e31b0f65934700aa6fa38074d4ad7bf7
ARG TS_SHA256_arm64=e900b0e6e25023a1e504b2c237ce2a32ea0535e006f8c1a1097a490886493b6c
ARG WS_SHA256_amd64=512edf4e7bb64fc133522220123514868fae75b5bae4124b53e396787276aa23
ARG WS_SHA256_arm64=148895f957a68be39e2b65d28c5f2065b9c58c4a0cfd48c560b2b3267f398464
# ca-certificates: wss:// needs it. iptables: masquerade for advertised subnet routes (TUN mode).
# wireguard-tools + iproute2: the `wireguard` pathways (kernel WireGuard, needs NET_ADMIN, to the lab bridge).
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl wireguard-tools iproute2 iptables \
 && ts=TS_SHA256_${TARGETARCH}; ws=WS_SHA256_${TARGETARCH} \
 && curl -fsSL -o /tmp/ts.tgz "https://pkgs.tailscale.com/stable/tailscale_${TS_VERSION}_${TARGETARCH}.tgz" \
 && echo "$(eval echo \$$ts)  /tmp/ts.tgz" | sha256sum -c - \
 && tar -xzf /tmp/ts.tgz -C /usr/local/bin --strip-components=1 \
      tailscale_${TS_VERSION}_${TARGETARCH}/tailscale tailscale_${TS_VERSION}_${TARGETARCH}/tailscaled \
 && curl -fsSL -o /tmp/ws.tgz "https://github.com/erebe/wstunnel/releases/download/v${WS_VERSION}/wstunnel_${WS_VERSION}_linux_${TARGETARCH}.tar.gz" \
 && echo "$(eval echo \$$ws)  /tmp/ws.tgz" | sha256sum -c - \
 && tar -xzf /tmp/ws.tgz -C /usr/local/bin --no-same-owner wstunnel \
 && chmod 0755 /usr/local/bin/wstunnel \
 && rm -f /tmp/ts.tgz /tmp/ws.tgz && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*
WORKDIR /app
RUN pip install pyyaml==6.0.2 h2==4.3.0
COPY agent.py autotrust.py dnsproxy.py netmark.py ./
# State (the tailnet node key) is in /var/lib/tailscale. A volume there is optional: see README.
CMD ["python", "/app/agent.py"]
