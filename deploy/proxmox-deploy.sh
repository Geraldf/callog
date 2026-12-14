#!/usr/bin/env bash
# Erstellt einen Debian-LXC-Container mit SIP-CallLog – oder aktualisiert ihn.
#
# Auf einem Proxmox-Node als root ausführen (im Verzeichnis sip-calllog):
#   ./deploy/proxmox-deploy.sh                    # neuer Container, nächste freie ID, DHCP
#   CTID=130 ./deploy/proxmox-deploy.sh           # feste ID; existiert sie, wird nur aktualisiert
#   NET_IP=192.168.1.50/24,gw=192.168.1.1 ./deploy/proxmox-deploy.sh
#
# Einstellbar über Umgebungsvariablen (Standardwerte in Klammern):
#   CTID (nächste freie)  CT_HOSTNAME (calllog)  STORAGE (local-lvm)  TEMPLATE_STORAGE (local)
#   BRIDGE (vmbr0)  NET_IP (dhcp)  VLAN ()  MEMORY (256)  DISK (2)  CORES (1)
set -euo pipefail

SRC_DIR=$(cd "$(dirname "$0")/.." && pwd)
CTID=${CTID:-}
CT_HOSTNAME=${CT_HOSTNAME:-calllog}
STORAGE=${STORAGE:-local-lvm}
TEMPLATE_STORAGE=${TEMPLATE_STORAGE:-local}
BRIDGE=${BRIDGE:-vmbr0}
NET_IP=${NET_IP:-dhcp}
VLAN=${VLAN:-}
MEMORY=${MEMORY:-256}
DISK=${DISK:-2}
CORES=${CORES:-1}

command -v pct >/dev/null || { echo "Fehler: bitte auf einem Proxmox-Node ausführen." >&2; exit 1; }

if [[ -n "$CTID" ]] && pct status "$CTID" &>/dev/null; then
  echo ">> Container $CTID existiert – Update der Anwendung"
else
  CTID=${CTID:-$(pvesh get /cluster/nextid)}
  echo ">> Lege Container $CTID ($CT_HOSTNAME) an"
  pveam update >/dev/null || true
  TEMPLATE=$(pveam available --section system | awk '{print $2}' \
             | grep -E '^debian-1[2-9]-standard_.*_amd64' | sort -V | tail -1)
  [[ -n "$TEMPLATE" ]] || { echo "Kein Debian-Template gefunden" >&2; exit 1; }
  if ! pveam list "$TEMPLATE_STORAGE" | grep -q "$TEMPLATE"; then
    echo ">> Lade Template $TEMPLATE"
    pveam download "$TEMPLATE_STORAGE" "$TEMPLATE"
  fi
  NET="name=eth0,bridge=$BRIDGE,ip=$NET_IP"
  [[ -n "$VLAN" ]] && NET+=",tag=$VLAN"
  pct create "$CTID" "$TEMPLATE_STORAGE:vztmpl/$TEMPLATE" \
    --hostname "$CT_HOSTNAME" --cores "$CORES" --memory "$MEMORY" --swap 256 \
    --rootfs "$STORAGE:$DISK" --net0 "$NET" --unprivileged 1 --features nesting=1 \
    --onboot 1 --timezone host --tags "sip;telekom" \
    --description "SIP-CallLog: protokolliert eingehende Telekom-Anrufe (Web-Portal Port 8080)"
fi

if ! pct status "$CTID" | grep -q running; then
  pct start "$CTID"
fi
echo ">> Warte auf Netzwerk im Container"
for _ in $(seq 1 30); do
  pct exec "$CTID" -- getent hosts deb.debian.org >/dev/null 2>&1 && break
  sleep 2
done

TARBALL=$(mktemp --suffix=.tgz)
trap 'rm -f "$TARBALL"' EXIT
tar czf "$TARBALL" -C "$SRC_DIR" --exclude=__pycache__ --exclude='*.pyc' \
  calllog pyproject.toml config.example.toml deploy
pct push "$CTID" "$TARBALL" /tmp/calllog.tgz
pct exec "$CTID" -- bash -c 'rm -rf /tmp/calllog-src && mkdir -p /tmp/calllog-src \
  && tar xzf /tmp/calllog.tgz -C /tmp/calllog-src && bash /tmp/calllog-src/deploy/install.sh /tmp/calllog-src \
  && rm -rf /tmp/calllog-src /tmp/calllog.tgz'

IP=$(pct exec "$CTID" -- hostname -I | awk '{print $1}')
cat <<EOF

=====================================================================
 Container:  $CTID ($CT_HOSTNAME) auf $(hostname)
 Portal:     http://$IP:8080
 Konfig:     pct exec $CTID -- nano /etc/calllog/config.toml
 Neustart:   pct exec $CTID -- systemctl restart calllog
 Log:        pct exec $CTID -- journalctl -u calllog -f
=====================================================================
EOF
