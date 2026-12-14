# SIP-CallLog

Meldet sich per SIP bei der Telekom (oder einem anderen SIP-Anbieter) an, speichert jeden
eingehenden Anruf in einer SQLite-Datenbank und zeigt alle Anrufe in einem Web-Portal –
nach Tagen gruppiert und filterbar.

```
Telekom (tel.t-online.de) ──SIP/UDP──▶ calllog (LXC auf Proxmox) ──▶ SQLite ──▶ Web-Portal :8080
```

## Wie es funktioniert

* Der Dienst registriert sich wie ein Telefon (Zoiper, Fritzbox …) mit Digest-Authentifizierung,

  erneuert die Registrierung automatisch und hält das NAT-Pinhole im Router mit Keepalives offen.
* Bei einem eingehenden Anruf antwortet er mit **180 Ringing**, nimmt aber **nie ab**.

  Andere registrierte Telefone klingeln ganz normal mit und können den Anruf annehmen.
* Endet das Klingeln, schickt die Telekom ein CANCEL. Daraus wird der Status abgeleitet:

  | Status       | Bedeutung                                              |
  | ------------ | ------------------------------------------------------ |
  | `angenommen` | ein anderes Gerät hat abgenommen (`Reason: cause=200`) |
  | `verpasst`   | Anrufer hat aufgelegt / niemand hat abgenommen         |
  | `abgelehnt`  | auf einem anderen Gerät abgelehnt (cause 486/600/603)  |
  | `klingelt`   | Anruf läuft gerade                                     |
* Gespeichert werden Zeitpunkt, Rufnummer (normalisiert, `+4930…` → `030…`), angezeigter Name,

  angerufene Nummer, Status und Klingeldauer. Unterdrückte Nummern erscheinen als „Nummer unterdrückt“.

**Web-Portal:** Zeitraum (Heute / 7 / 30 / 90 Tage / Alle / eigener Von–Bis-Bereich), Suche nach
Nummer oder Name (auch `+49…`-Schreibweise), Status-Filter, Filter nach angerufener Nummer,
Klick auf eine Nummer zeigt alle Anrufe dieser Nummer, CSV-Export, Auto-Refresh,
Registrierungsstatus oben rechts. Zusätzlich `GET /api/calls` (JSON) und `GET /health`.

## Konfiguration

`config.example.toml` nach `/etc/calllog/config.toml` kopieren und die Werte **aus dem funktionierenden
Zoiper-Konto übernehmen**:

| Zoiper                         | config.toml | Telekom-typisch                                     |
| ------------------------------ | ----------- | --------------------------------------------------- |
| Benutzername                   | `user`      | Rufnummer mit Vorwahl, z. B. `0891234567`           |
| Authentifizierungs-Benutzer    | `auth_user` | Telekom-Login (E-Mail) bzw. `anonymous@t-online.de` |
| Passwort                       | `password`  | SIP-/Telefonie-Passwort                             |
| Domain / Host                  | `domain`    | `tel.t-online.de`                                   |
| Outbound-Proxy (falls gesetzt) | `registrar` | meist leer                                          |

Mehrere Rufnummern = mehrere `[[accounts]]`-Blöcke.

## Deployment auf Proxmox (LXC)

Variante A – vom Mac aus in einem Schritt (SSH-Zugang als root zum Node nötig):

```bash
cd sip-calllog
PVE_HOST=root@foxmox2 ./deploy/remote-deploy.sh
```

Variante B – direkt auf dem Proxmox-Node (Ordner `sip-calllog` dorthin kopieren):

```bash
./deploy/proxmox-deploy.sh
```

Das Skript lädt bei Bedarf das aktuelle Debian-Template, legt einen unprivilegierten Container
an (256 MB RAM, 2 GB Disk, DHCP auf `vmbr0`, Autostart), installiert die App unter `/opt/calllog`
mit systemd-Dienst `calllog` und gibt die Portal-Adresse aus. Anpassbar über Umgebungsvariablen:
`CTID`, `CT_HOSTNAME`, `STORAGE`, `BRIDGE`, `NET_IP` (z. B. `192.168.1.50/24,gw=192.168.1.1`),
`VLAN`, `MEMORY`, `DISK`, `CORES`.

Danach:

```bash
pct exec <CTID> -- nano /etc/calllog/config.toml
pct exec <CTID> -- systemctl start calllog
pct exec <CTID> -- journalctl -u calllog -f
```

Im Log sollte `[Festnetz] registriert (…s)` erscheinen. **Update:** dasselbe Skript mit
`CTID=<id>` erneut ausführen – Konfiguration und Datenbank bleiben erhalten.

Alternativ läuft die App per `docker compose up -d` (mit `network_mode: host`).

## Hinweise zur Telekom

* Die Registrierung funktioniert nur aus dem Telekom-Netz des Anschlusses (wie bei Zoiper).
* Die Telekom erlaubt in der Regel mehrere gleichzeitige Registrierungen pro Rufnummer; die Fritzbox/das

  Telefon klingelt also weiter. Läuft Zoiper parallel auf demselben Konto, ist das ebenfalls ok.
* Kein Port-Forwarding nötig: Der Dienst baut die Verbindung selbst auf und hält sie offen.

  Wenn Registrierung klappt, aber keine Anrufe ankommen: `keepalive_interval` verkleinern (z. B. 10)
  oder dem Container eine feste IP geben.
* Datenbank: `/var/lib/calllog/calls.db` (SQLite) – wird von Proxmox-Backups des Containers mitgesichert.

## Entwicklung

```bash
python3 -m venv .venv && .venv/bin/pip install -e . httpx
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/calllog --config config.toml
```

Die Tests simulieren einen Telekom-Registrar (401-Challenge, Digest-Prüfung, INVITE/CANCEL) und
prüfen Registrierung, Anrufstatus, Retransmissions, Abwehr fremder INVITEs sowie das Portal.
