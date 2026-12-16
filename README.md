# tunnel-gateway

Code for the homelab's tunnel: a way into (and out of) the lab from networks that block Tailscale.

| Folder | What it is | Image |
| :--- | :--- | :--- |
| [agent/](agent/README.md) | The container run on a server anywhere | `ghcr.io/vmd1-lab/tunnel-agent` |
| [bridge/](bridge/README.md) | The lab bridge, one pod per agent that wants every port | `ghcr.io/vmd1-lab/tunnel-bridge` |
| [controller/](controller) | The `TunnelAgent` controller (`controller.py`) and the gateway's restrictions sync (`sync.py`) | `ghcr.io/vmd1-lab/tunnel-controller` |

Deployment manifests, CRDs and secrets are not here: they live in the private homelab repo.
Pushing to `main` builds the images; nothing deploys from this repo.

```bash
pip install pytest pyyaml==6.0.2 h2==4.3.0
python -m pytest agent controller
```
