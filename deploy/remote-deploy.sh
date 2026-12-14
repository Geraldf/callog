#!/usr/bin/env bash
# Vom Mac/Laptop aus: Projekt auf einen Proxmox-Node kopieren und dort proxmox-deploy.sh ausführen.
#   PVE_HOST=root@foxmox2 ./deploy/remote-deploy.sh
#   PVE_HOST=root@foxmox2 CTID=130 NET_IP=192.168.1.50/24,gw=192.168.1.1 ./deploy/remote-deploy.sh
set -euo pipefail
: "${PVE_HOST:?Bitte PVE_HOST setzen, z. B. PVE_HOST=root@foxmox2}"
SRC_DIR=$(cd "$(dirname "$0")/.." && pwd)

ENV_VARS=""
for v in CTID CT_HOSTNAME STORAGE TEMPLATE_STORAGE BRIDGE NET_IP VLAN MEMORY DISK CORES; do
  [[ -n "${!v:-}" ]] && ENV_VARS+="$v=$(printf %q "${!v}") "
done

tar czf - -C "$SRC_DIR" --exclude=.venv --exclude=__pycache__ --exclude='*.db' \
  calllog pyproject.toml config.example.toml deploy \
  | ssh "$PVE_HOST" 'rm -rf /root/sip-calllog && mkdir -p /root/sip-calllog && tar xzf - -C /root/sip-calllog'
ssh -t "$PVE_HOST" "cd /root/sip-calllog && ${ENV_VARS}bash deploy/proxmox-deploy.sh"
