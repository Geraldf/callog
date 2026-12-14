#!/usr/bin/env bash
# Installiert / aktualisiert SIP-CallLog auf Debian (im LXC-Container oder einer VM).
# Aufruf als root:  bash deploy/install.sh [Quellverzeichnis]
set -euo pipefail

SRC=${1:-$(cd "$(dirname "$0")/.." && pwd)}
APP=/opt/calllog
export DEBIAN_FRONTEND=noninteractive

echo ">> Pakete"
apt-get update -qq
apt-get install -y -qq python3 python3-venv ca-certificates >/dev/null

id calllog &>/dev/null || useradd --system --home-dir /var/lib/calllog --shell /usr/sbin/nologin calllog
install -d -o calllog -g calllog -m 750 /var/lib/calllog
install -d -m 755 /etc/calllog

echo ">> Anwendung nach $APP"
rm -rf "$APP/src"
mkdir -p "$APP/src"
cp -r "$SRC/calllog" "$SRC/pyproject.toml" "$APP/src/"
[[ -x "$APP/venv/bin/python" ]] || python3 -m venv "$APP/venv"
"$APP/venv/bin/pip" install -q --upgrade pip
"$APP/venv/bin/pip" install -q "$APP/src"
"$APP/venv/bin/pip" install -q --force-reinstall --no-deps "$APP/src"

NEW_CONFIG=0
if [[ ! -f /etc/calllog/config.toml ]]; then
  install -m 640 -o root -g calllog "$SRC/config.example.toml" /etc/calllog/config.toml
  NEW_CONFIG=1
fi

install -m 644 "$SRC/deploy/calllog.service" /etc/systemd/system/calllog.service
systemctl daemon-reload
systemctl enable calllog >/dev/null 2>&1

if [[ $NEW_CONFIG -eq 1 ]]; then
  cat <<'EOF'

>> Neue Konfiguration angelegt: /etc/calllog/config.toml
   Bitte SIP-Zugangsdaten (wie in Zoiper) und Portal-Passwort eintragen, dann:
     systemctl start calllog
EOF
else
  systemctl restart calllog
  sleep 3
  systemctl --no-pager --lines=8 status calllog || true
fi
