# syntax=docker/dockerfile:1
# The lab bridge: one pod per TunnelAgent with `bridge: true` (run by the tunnel controller, ../controller).
# A Tailscale device in the homelab that forwards every port to the agent over WireGuard, and masquerades the agent into the tailnet.
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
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
