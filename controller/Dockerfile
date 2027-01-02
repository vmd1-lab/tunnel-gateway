# syntax=docker/dockerfile:1
# The TunnelAgent controller (controller.py) and the gateway's restrictions sync (sync.py): standard library only.
FROM python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b
LABEL org.opencontainers.image.source="https://github.com/vmd1-lab/tunnel-gateway" \
      org.opencontainers.image.description="Homelab tunnel gateway controller: TunnelAgent credentials and wstunnel restrictions"
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
# /code is where controller.py looks for provision.template.sh by default.
COPY controller.py sync.py provision.template.sh /code/
USER 65532:65532
CMD ["python3", "-u", "/code/controller.py"]
