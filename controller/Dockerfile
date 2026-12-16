# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# The TunnelAgent controller (controller.py) and the gateway's restrictions sync (sync.py): standard library only.
FROM python:3.15-alpine@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd
LABEL org.opencontainers.image.source="https://github.com/vmd1-lab/tunnel-gateway" \
      org.opencontainers.image.description="Homelab tunnel gateway controller: TunnelAgent credentials and wstunnel restrictions"
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
# /code is where controller.py looks for provision.template.sh by default.
COPY --chmod=0644 controller.py sync.py provision.template.sh /code/
USER 65532:65532
CMD ["python3", "-u", "/code/controller.py"]
