# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# The lab bridge: one pod per TunnelAgent with `bridge: true` (run by the tunnel controller, ../controller).
# A Tailscale device in the homelab that forwards every port to the agent over WireGuard, and masquerades the agent into the tailnet.
FROM python:3.12-slim@sha256:4840d514c583a4d3d8cad3940e68dee6f0f6f3635c12fcd0a3d74c21a5b93a54
LABEL org.opencontainers.image.source="https://github.com/vmd1-lab/tunnel-gateway" \
      org.opencontainers.image.description="Homelab tunnel bridge: a Tailscale device forwarding all ports to a tunnel-agent over WireGuard"
ARG TARGETARCH
ARG TS_VERSION=1.104.5
# Checksums are for linux/amd64 and linux/arm64; bump them with the version (same as agent/Dockerfile).
ARG TS_SHA256_amd64=720cbbccbfc03d8b55df72afc19e5a72e31b0f65934700aa6fa38074d4ad7bf7
ARG TS_SHA256_arm64=e900b0e6e25023a1e504b2c237ce2a32ea0535e006f8c1a1097a490886493b6c
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl wireguard-tools iproute2 iptables procps \
 && ts=TS_SHA256_${TARGETARCH} \
 && curl -fsSL -o /tmp/ts.tgz "https://pkgs.tailscale.com/stable/tailscale_${TS_VERSION}_${TARGETARCH}.tgz" \
 && echo "$(eval echo \$$ts)  /tmp/ts.tgz" | sha256sum -c - \
 && tar -xzf /tmp/ts.tgz -C /usr/local/bin --strip-components=1 \
      tailscale_${TS_VERSION}_${TARGETARCH}/tailscale tailscale_${TS_VERSION}_${TARGETARCH}/tailscaled \
 && rm -f /tmp/ts.tgz && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*
COPY entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh
# State (the tailnet node key) is in /var/lib/tailscale: an emptyDir, so use an ephemeral auth key.
ENTRYPOINT ["/entrypoint.sh"]
