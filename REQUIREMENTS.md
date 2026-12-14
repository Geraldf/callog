# SIP-CallLog – Anforderungsdokument

|             |                                                         |
| ----------- | ------------------------------------------------------- |
| **Produkt** | SIP-CallLog (`sip-calllog`)                             |
| **Version** | 1.0.0                                                   |
| **Status**  | Ist-Stand: aus der aktuellen Implementierung abgeleitet |
| **Stand**   | 14.12.2026                                              |

---

## 1. Zweck und Ziel

SIP-CallLog führt ein lückenloses Protokoll aller **eingehenden Anrufe** auf einem oder mehreren
Festnetzanschlüssen (primär Deutsche Telekom, `tel.t-online.de`). Der Dienst meldet sich dazu
selbst wie ein zusätzliches SIP-Telefon beim Anbieter an, **nimmt aber nie ab**. Alle Anrufe
werden in einer SQLite-Datenbank gespeichert und in einem Web-Portal angezeigt.

### 1.1 Ziele

- Jeder eingehende Anruf wird erfasst, auch wenn kein Telefon abgenommen hat.
- Bestehende Endgeräte (Fritzbox, Telefone, Softphones wie Zoiper) funktionieren weiter wie bisher.
- Für den Betrieb ist kein Port-Forwarding und kein Eingriff in den Router nötig.
- Einfacher Betrieb als Dienst in einem Proxmox-LXC oder in Docker.

### 1.2 Nicht-Ziele (außerhalb des Umfangs)

- Anrufe annehmen, Audio/RTP, Anrufbeantworter oder Aufzeichnung
- Ausgehende Anrufe
- Benachrichtigungen (Push, E-Mail, Messenger)
- Telefonbuch oder Rückwärtssuche von Namen
- Benutzerverwaltung mit mehreren Rollen
- SIP über TCP/TLS, IPv6-Registrierung

---

## 2. Systemüberblick

```
SIP-Anbieter ──SIP/UDP──▶ SipUserAgent ──▶ CallStore (SQLite) ──▶ Web-Portal (FastAPI, :8080)
                              ▲                                        │
                              └──────── Registrierungsstatus ──────────┘
```

| Komponente     | Modul                                     | Aufgabe                                                      |
| -------------- | ----------------------------------------- | ------------------------------------------------------------ |
| SIP-User-Agent | `calllog/sip.py`                          | Registrierung, NAT-Keepalive, Verarbeitung von INVITE/CANCEL |
| Speicher       | `calllog/db.py`                           | Anrufe in SQLite speichern und abfragen                      |
| Web-Portal     | `calllog/web.py`, `templates/`, `static/` | Anzeige, Filter, CSV, JSON-API, Health-Check                 |
| Konfiguration  | `calllog/config.py`                       | TOML-Datei laden und prüfen                                  |
| Startpunkt     | `calllog/__main__.py`                     | CLI `calllog`, Start und Stopp aller Komponenten             |

Laufzeit: ein Python-Prozess (asyncio), in dem SIP-Agent und Webserver (uvicorn) gemeinsam laufen.

---

## 3. Funktionale Anforderungen

### 3.1 SIP-Registrierung

| ID            | Anforderung                                                                                                                                                                                                                                           |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **FR-REG-01** | Das System registriert sich per `REGISTER` über UDP für jedes konfigurierte Konto beim Anbieter.                                                                                                                                                      |
| **FR-REG-02** | Es unterstützt mehrere Konten (Rufnummern) gleichzeitig über einen gemeinsamen lokalen UDP-Port (Standard 5070).                                                                                                                                      |
| **FR-REG-03** | Digest-Authentifizierung nach RFC 2617/7616 mit den Algorithmen `MD5`, `MD5-sess`, `SHA-256` und `SHA-256-sess`, mit und ohne `qop=auth`. Antworten auf `401` und `407` werden unterstützt.                                                           |
| **FR-REG-04** | Für die Authentifizierung wird ein eigener Benutzername (`auth_user`) verwendet; ist keiner angegeben, wird `user` genommen.                                                                                                                          |
| **FR-REG-05** | Der Server wird wie bei einem Telefon nach RFC 3263 gefunden: zuerst über den SRV-Eintrag `_sip._udp.<domain>` (nach Priorität und Gewicht), sonst über den A-Record. Eine IP-Adresse oder ein explizit angegebener Port überspringt die SRV-Abfrage. |
| **FR-REG-06** | Optional kann ein Outbound-Proxy (`registrar`) angegeben werden, der statt der Domain verwendet wird.                                                                                                                                                 |
| **FR-REG-07** | Die Registrierung wird nach der Hälfte der vom Server gewährten Dauer erneuert, frühestens nach 15 s. Die gewährte Dauer stammt aus dem `expires`-Parameter des Contact-Headers oder aus dem `Expires`-Header.                                        |
| **FR-REG-08** | Bei `423 Interval Too Brief` wird mit `Min-Expires` (sonst mit doppelter Dauer) erneut registriert.                                                                                                                                                   |
| **FR-REG-09** | Schlägt eine Registrierung fehl, wird es nach 15 s erneut versucht; die Wartezeit verdoppelt sich bis höchstens 300 s.                                                                                                                                |
| **FR-REG-10** | Ist die Authentifizierung mehr als zweimal gescheitert (ohne `stale=true`), wird der Versuch mit der Meldung „Benutzer/Passwort prüfen“ abgebrochen.                                                                                                  |
| **FR-REG-11** | Beim Beenden meldet sich das System ab (`REGISTER` mit `Expires: 0`, höchstens 4 s Wartezeit).                                                                                                                                                        |
| **FR-REG-12** | Requests werden bei UDP wiederholt gesendet (Timer E/F: 0,5 s, verdoppelt bis 4 s, Abbruch nach 32 s).                                                                                                                                                |
| **FR-REG-13** | Der Zustand jedes Kontos (`init`, `registering`, `registered`, `error`, `stopped`), der letzte Fehler, die öffentliche Adresse und die Restlaufzeit werden für das Portal bereitgehalten.                                                             |

### 3.2 NAT-Behandlung

| ID            | Anforderung                                                                                                                                                                      |
| ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **FR-NAT-01** | Jeder Request enthält `rport` im Via-Header. Die öffentliche Adresse wird aus `received`/`rport` der Antwort übernommen (auch aus 401-Antworten).                                |
| **FR-NAT-02** | Ändert sich die öffentliche Adresse nach einer erfolgreichen Registrierung, wird sofort mit korrigiertem Contact-Header neu registriert (abschaltbar mit `nat_contact = false`). |
| **FR-NAT-03** | Alle `keepalive_interval` Sekunden (Standard 20 s) wird an jeden registrierten Server ein CRLF-Keepalive (`\r\n\r\n`) gesendet, damit der Router die Verbindung offen hält.      |
| **FR-NAT-04** | Die lokale IP-Adresse wird automatisch über die Route zum Server ermittelt; mit `local_ip` kann sie fest eingestellt werden.                                                     |

### 3.3 Verarbeitung eingehender Anrufe

| ID             | Anforderung                                                                                                                                                                                                                                                                            |
| -------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **FR-CALL-01** | Auf ein `INVITE` antwortet das System mit `100 Trying` und dann mit `180 Ringing`. Es nimmt den Anruf **niemals** an (kein `200 OK` auf ein INVITE).                                                                                                                                   |
| **FR-CALL-02** | Das INVITE wird anhand der Request-URI oder des `To`-Headers einem Konto zugeordnet. Verglichen wird mit `user` bzw. `number`, wobei unterschiedliche Schreibweisen (`+49…`, `0049…`, `0…`) als gleich gelten. Gibt es kein passendes Konto, antwortet das System mit `404 Not Found`. |
| **FR-CALL-03** | Ist `allowed_networks` gesetzt, werden INVITEs von anderen Quell-IPs mit `403 Forbidden` abgewiesen und protokolliert.                                                                                                                                                                 |
| **FR-CALL-04** | Bei Beginn eines Anrufs wird sofort ein Datensatz mit dem Status `ringing` angelegt.                                                                                                                                                                                                   |
| **FR-CALL-05** | Ein `CANCEL` wird mit `200 OK` beantwortet, das INVITE mit `487 Request Terminated` abgeschlossen. Der Status ergibt sich aus dem `Reason`-Header (siehe 3.4).                                                                                                                         |
| **FR-CALL-06** | Kommt nach `max_ring_seconds` (Standard 300 s) kein CANCEL, wird der Anruf mit `480 Temporarily Unavailable` beendet und als `missed` gespeichert.                                                                                                                                     |
| **FR-CALL-07** | Die Abschlussantwort wird wiederholt gesendet, bis ein `ACK` kommt (höchstens 32 s). Danach bleibt der Anruf noch 32 s im Speicher, um verspätete Wiederholungen abzufangen.                                                                                                           |
| **FR-CALL-08** | Wird ein INVITE erneut gesendet (gleiche Call-ID), entsteht kein neuer Datensatz; das System schickt die letzte Antwort noch einmal.                                                                                                                                                   |
| **FR-CALL-09** | `OPTIONS`, `NOTIFY` und `BYE` werden mit `200 OK` beantwortet (`OPTIONS` mit `Allow` und `Accept`), andere Methoden mit `405 Method Not Allowed`. Ein CANCEL zu einem unbekannten Anruf erhält `481`.                                                                                  |
| **FR-CALL-10** | Unlesbare Pakete und leere Keepalive-Pakete werden stillschweigend verworfen.                                                                                                                                                                                                          |

### 3.4 Ermittlung des Anrufstatus

| Interner Status      | Anzeige    | Bedingung                                                              |
| -------------------- | ---------- | ---------------------------------------------------------------------- |
| `ringing`            | klingelt   | Anruf läuft noch                                                       |
| `answered_elsewhere` | angenommen | `Reason` enthält `cause=200` oder „elsewhere“                          |
| `declined`           | abgelehnt  | `Reason` enthält `cause=486`, `600` oder `603`, „declined“ oder „busy“ |
| `missed`             | verpasst   | alle anderen CANCELs sowie Zeitüberschreitung                          |
| `unknown`            | unbekannt  | Anruf lief noch, als der Dienst neu gestartet wurde                    |

| ID             | Anforderung                                                                                                                   |
| -------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| **FR-STAT-01** | Beim Start werden alle Datensätze mit dem Status `ringing` auf `unknown` gesetzt, mit dem Grund „Dienst wurde neu gestartet“. |

### 3.5 Anruferkennung und Rufnummern

| ID           | Anforderung                                                                                                                                                                                                                                  |
| ------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **FR-ID-01** | Die Rufnummer des Anrufers wird aus dem `From`-Header gelesen.                                                                                                                                                                               |
| **FR-ID-02** | Ist `From` anonym (`anonymous`, `unknown`, `restricted`, `unavailable`, `private`, leer oder `anonymous.invalid`), wird `P-Asserted-Identity` verwendet (auch als `tel:`-URI), sofern der `Privacy`-Header nicht `id` oder `header` enthält. |
| **FR-ID-03** | Unterdrückte Nummern werden als `NULL` gespeichert und als „Nummer unterdrückt“ angezeigt.                                                                                                                                                   |
| **FR-ID-04** | Rufnummern werden in nationale Schreibweise umgewandelt: `+49…`/`0049…` → `0…`, andere Länder `+33…` → `0033…`. Leerzeichen, `-`, `/`, `()` und `.` werden entfernt. Die Ländervorwahl ist einstellbar (`country_code`, Standard `49`).      |
| **FR-ID-05** | Der Anzeigename wird nur gespeichert, wenn er nicht anonym ist und sich von der Nummer unterscheidet.                                                                                                                                        |
| **FR-ID-06** | Gespeichert wird auch die angerufene Nummer (aus `To`, normalisiert; sonst die Nummer bzw. der Benutzer des Kontos).                                                                                                                         |
| **FR-ID-07** | Der SIP-Parser unterstützt Kurzformen von Header-Namen und über mehrere Zeilen umbrochene Header.                                                                                                                                            |

### 3.6 Datenspeicherung

| ID           | Anforderung                                                                                                                                                                                                    |
| ------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **FR-DB-01** | Gespeichert wird in SQLite im WAL-Modus. Der Pfad ist einstellbar (Standard `/var/lib/calllog/calls.db`); das Verzeichnis wird bei Bedarf angelegt.                                                            |
| **FR-DB-02** | Die Tabelle `calls` enthält: `id`, `call_id`, `started_at`, `ended_at` (ISO-8601, UTC), `account`, `called_number`, `caller_number`, `caller_name`, `caller_uri`, `asserted_identity`, `status`, `end_reason`. |
| **FR-DB-03** | Es gibt Indizes auf `started_at` und `caller_number`.                                                                                                                                                          |
| **FR-DB-04** | Mehrere Threads können gleichzeitig zugreifen (ein Lock pro Verbindung).                                                                                                                                       |
| **FR-DB-05** | Die Klingeldauer wird nicht gespeichert, sondern aus `ended_at − started_at` berechnet.                                                                                                                        |

### 3.7 Web-Portal

| ID            | Anforderung                                                                                                                                                                                                    |
| ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **FR-WEB-01** | `GET /` zeigt die Anrufe, nach Kalendertagen gruppiert (neueste zuerst). Jeder Tag hat eine Überschrift wie „Montag, 14. Dezember 2026“ bzw. „Heute“/„Gestern“ sowie die Zahl aller und der verpassten Anrufe. |
| **FR-WEB-02** | Pro Anruf werden Uhrzeit, Rufnummer, Name, angerufene Nummer, Status und Klingeldauer angezeigt (z. B. `12 s`, `1:05 min`).                                                                                    |
| **FR-WEB-03** | Zeiträume: `heute`, `7`, `30` (Standard), `90` Tage, `alle` sowie ein eigener Von–Bis-Bereich. Ist „Von“ später als „Bis“, werden die Daten vertauscht.                                                        |
| **FR-WEB-04** | Die Suche findet Nummern oder Namen. Sieht die Eingabe wie eine Rufnummer aus, wird sie vor der Suche normalisiert (eine Suche nach `+49 30…` findet `030…`). Sonst wird in Name, Nummer und URI gesucht.      |
| **FR-WEB-05** | Es kann nach Status gefiltert werden, zusätzlich nach „anonym“ (unterdrückte Nummer).                                                                                                                          |
| **FR-WEB-06** | Es kann nach angerufener Nummer (Leitung) gefiltert werden; zur Auswahl stehen alle Nummern aus der Datenbank.                                                                                                 |
| **FR-WEB-07** | Ein Klick auf eine Rufnummer zeigt alle Anrufe dieser Nummer über den gesamten Zeitraum. Ruft eine Nummer öfter an, steht die Gesamtzahl dabei (z. B. `3×`).                                                   |
| **FR-WEB-08** | Eine Statistik zeigt für den gewählten Zeitraum: alle, verpasste, angenommene und anonyme Anrufe sowie die Zahl verschiedener Anrufer.                                                                         |
| **FR-WEB-09** | Oben rechts wird der Registrierungsstatus jedes Kontos angezeigt (OK nur, wenn `registered` und noch nicht abgelaufen), mit Fehlermeldung und öffentlicher Adresse.                                            |
| **FR-WEB-10** | Die Seite lädt sich automatisch neu: alle 5 s, solange ein Anruf klingelt, sonst alle 30 s. Das lässt sich abschalten, und während einer Eingabe wird nicht neu geladen.                                       |
| **FR-WEB-11** | Es werden höchstens 5000 Anrufe angezeigt; darüber erscheint ein Hinweis, den Zeitraum einzuschränken.                                                                                                         |
| **FR-WEB-12** | Alle Zeiten werden in der eingestellten Zeitzone angezeigt (Standard `Europe/Berlin`). Die Tagesgrenzen der Filter werden in dieser Zeitzone berechnet.                                                        |
| **FR-WEB-13** | Alle Filter stehen in der URL, sodass sich eine Ansicht als Lesezeichen speichern lässt. Mit „Zurücksetzen“ werden alle Filter gelöscht.                                                                       |

### 3.8 Export und Schnittstellen

| ID            | Anforderung                                                                                                                                                                                             |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **FR-API-01** | `GET /export.csv` liefert die gefilterte Liste als CSV: Trennzeichen `;`, UTF-8 mit BOM (damit Excel sie richtig öffnet), Spalten `Datum; Uhrzeit; Anrufer; Name; Angerufen; Status; Klingeldauer (s)`. |
| **FR-API-02** | `GET /api/calls` liefert die gefilterten Datensätze als JSON, mit denselben Parametern wie das Portal.                                                                                                  |
| **FR-API-03** | `GET /health` liefert `{"ok": …, "accounts": [{label, status}]}` mit HTTP 200, wenn alle Konten registriert sind, sonst 503. Ohne konfigurierte Konten gilt der Dienst als OK.                          |
| **FR-API-04** | Die automatische OpenAPI- und Swagger-Dokumentation ist abgeschaltet.                                                                                                                                   |

### 3.9 Konfiguration

| ID            | Anforderung                                                                                                                                                               |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **FR-CFG-01** | Die Konfiguration steht in einer TOML-Datei. Der Pfad wird mit `-c/--config` oder der Umgebungsvariable `CALLLOG_CONFIG` angegeben (Standard `/etc/calllog/config.toml`). |
| **FR-CFG-02** | Abschnitte: `[[accounts]]` (beliebig viele), `[sip]`, `[web]`, `[database]` und `[logging]`.                                                                              |
| **FR-CFG-03** | In einem Konto sind `user`, `password` und `domain` Pflicht; `label`, `auth_user`, `registrar`, `number` und `expires` (Standard 600) sind optional.                      |
| **FR-CFG-04** | Unbekannte oder fehlende Felder führen zu einer verständlichen Fehlermeldung, und der Dienst startet nicht.                                                               |
| **FR-CFG-05** | Ohne Konten startet nur das Web-Portal, mit einer Warnung im Log.                                                                                                         |

---

## 4. Nicht-funktionale Anforderungen

### 4.1 Sicherheit

| ID             | Anforderung                                                                                                                                                                               |
| -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **NFR-SEC-01** | Optionaler Login per HTTP Basic Auth für alle Seiten außer `/health`. Der Vergleich erfolgt in konstanter Zeit (`secrets.compare_digest`).                                                |
| **NFR-SEC-02** | `/health` gibt nur Kontoname und Status preis, keine Fehlermeldungen und keine IP-Adressen.                                                                                               |
| **NFR-SEC-03** | Mit `allowed_networks` lassen sich INVITEs auf die Netze des Anbieters beschränken (z. B. `217.0.0.0/13`).                                                                                |
| **NFR-SEC-04** | Alle Ausgaben in HTML-Vorlagen werden automatisch maskiert (Jinja2 `autoescape`), um XSS über Anrufernamen zu verhindern.                                                                 |
| **NFR-SEC-05** | Datenbankabfragen sind immer parametrisiert.                                                                                                                                              |
| **NFR-SEC-06** | Die Konfigurationsdatei enthält Passwörter; empfohlen sind die Rechte `640`. `config.toml` und `*.db` sind von Git ausgeschlossen.                                                        |
| **NFR-SEC-07** | Der systemd-Dienst läuft als eigener Benutzer `calllog` mit `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome` und `PrivateTmp`. Schreibzugriff besteht nur auf `/var/lib/calllog`. |

### 4.2 Zuverlässigkeit

| ID             | Anforderung                                                                                                    |
| -------------- | -------------------------------------------------------------------------------------------------------------- |
| **NFR-REL-01** | Der Dienst startet nach einem Absturz automatisch neu (`Restart=always`, 5 s Pause; Docker: `unless-stopped`). |
| **NFR-REL-02** | Fehler bei der Registrierung beenden den Dienst nicht, sondern führen zu einem neuen Versuch (FR-REG-09).      |
| **NFR-REL-03** | Ein Fehler beim Speichern des Anrufendes wird protokolliert, ohne die SIP-Verarbeitung zu stören.              |
| **NFR-REL-04** | Nach einem Neustart bleiben keine Anrufe dauerhaft im Status „klingelt“ (FR-STAT-01).                          |

### 4.3 Kompatibilität

| ID              | Anforderung                                                                                                                                       |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| **NFR-COMP-01** | Andere Geräte auf demselben Konto (Fritzbox, Zoiper usw.) klingeln weiter und können den Anruf annehmen.                                          |
| **NFR-COMP-02** | Das System funktioniert mit der Telekom (`tel.t-online.de`, die nur SRV-Einträge und keinen A-Record hat) und mit anderen SIP-Anbietern über UDP. |
| **NFR-COMP-03** | Die Registrierung bei der Telekom ist nur aus dem Telekom-Netz des jeweiligen Anschlusses möglich. Das ist eine Vorgabe des Anbieters.            |

### 4.4 Betrieb und Ressourcen

| ID             | Anforderung                                                                                                                                                                                                          |
| -------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **NFR-OPS-01** | Benötigt Python ≥ 3.11 sowie die Pakete `fastapi`, `uvicorn`, `jinja2`, `tzdata` und `dnspython`.                                                                                                                    |
| **NFR-OPS-02** | Läuft in einem unprivilegierten Proxmox-LXC mit 256 MB RAM und 2 GB Festplatte.                                                                                                                                      |
| **NFR-OPS-03** | Deployment per Skript: `deploy/remote-deploy.sh` (vom Mac), `deploy/proxmox-deploy.sh` (auf dem Node) oder `docker compose` mit `network_mode: host`. Bei einem Update bleiben Konfiguration und Datenbank erhalten. |
| **NFR-OPS-04** | Logs gehen nach stdout (journald); das Log-Level ist einstellbar. Registrierungen, Anrufe und Fehler werden protokolliert.                                                                                           |
| **NFR-OPS-05** | Die Datenbank wird mit den Proxmox-Backups des Containers gesichert; ein eigenes Backup ist nicht nötig.                                                                                                             |

### 4.5 Bedienbarkeit

| ID            | Anforderung                                                                                                                     |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| **NFR-UX-01** | Die Oberfläche ist komplett auf Deutsch (Wochentage, Monate, Statusbezeichnungen, Fehlermeldungen).                             |
| **NFR-UX-02** | Die Konfiguration lässt sich 1:1 aus einem funktionierenden Zoiper-Konto übernehmen; die README enthält eine Zuordnungstabelle. |

---

## 5. Qualitätssicherung

Automatisierte Tests (`tests/test_calllog.py`, `unittest`) prüfen:

- Rufnummern-Normalisierung, Name-Addr-Parsing, Anruferkennung (inkl. P-Asserted-Identity und Privacy)
- Status-Ermittlung aus dem `Reason`-Header
- SIP-Parser (Kurzformen von Header-Namen, umbrochene Header)
- Ende-zu-Ende gegen einen simulierten Telekom-Registrar: 401-Challenge und Digest-Prüfung,

  INVITE/CANCEL mit Statusauswertung, wiederholt gesendete Nachrichten, Abweisung fremder INVITEsxq
  sowie die Portal-Endpunkte

Ausführen: `python -m unittest discover -s tests -v`

---

## 6. Bekannte Einschränkungen

| #   | Einschränkung                                                                                                                                       |
| --- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| L-1 | Nur UDP; kein SIP über TCP/TLS und keine SRTP-Unterstützung (wird nicht gebraucht, da nie abgenommen wird).                                         |
| L-2 | DNS-Auflösung nur über IPv4 (`AF_INET`).                                                                                                            |
| L-3 | Antwortet ein Server per SRV, wird nur das erste erreichbare Ziel verwendet; bei einem Ausfall wird erst bei der nächsten Registrierung gewechselt. |
| L-4 | Portal und API zeigen höchstens 5000 Einträge pro Abfrage; es gibt keine Seitenaufteilung.                                                          |
| L-5 | Keine Datenbank-Migrationen: Das Schema wird nur mit `CREATE TABLE IF NOT EXISTS` angelegt.                                                         |
| L-6 | Basic Auth ohne eigenes TLS; für den Zugriff von außen ist ein Reverse-Proxy mit HTTPS nötig.                                                       |
| L-7 | Daten werden nicht automatisch gelöscht; es gibt keine Aufbewahrungsfrist (relevant für die DSGVO).                                                 |
| L-8 | Die Status-Ermittlung hängt davon ab, dass der Anbieter beim CANCEL einen `Reason`-Header mitschickt; ohne ihn gilt jeder Anruf als „verpasst“.     |

