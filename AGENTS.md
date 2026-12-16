# AGENTS.md – Hinweise für KI-Coding-Agenten

SIP-CallLog registriert sich per SIP/UDP bei der Telekom (o. a. Anbieter), protokolliert
eingehende Anrufe in SQLite und zeigt sie in einem FastAPI-Web-Portal. Fachliche Details:
[REQUIREMENTS.md](REQUIREMENTS.md), Betrieb: [README.md](README.md).

## Befehle

```bash
python3 -m venv .venv && .venv/bin/pip install -e . httpx   # Setup (httpx nur für Tests)
.venv/bin/python -m unittest discover -s tests -v            # Tests – vor jedem Commit
.venv/bin/calllog --config config.toml                       # lokal starten (Portal :8080)
```

Es gibt keinen Linter/Formatter in der Toolchain. Stil: wie der umgebende Code
(Typannotationen, `from __future__ import annotations`, Zeilen ≤ ~110 Zeichen).

## Architektur in 30 Sekunden

| Datei                 | Rolle                                               | Darf importieren                             |
| --------------------- | --------------------------------------------------- | -------------------------------------------- |
| `calllog/sip.py`      | SIP-Stack (Parser, Digest, REGISTER, INVITE/CANCEL) | nur stdlib + `dnspython`                     |
| `calllog/db.py`       | `CallStore` (SQLite)                                | `sip` (für `CallerInfo`, `normalize_number`) |
| `calllog/web.py`      | FastAPI-App, Filter, CSV, `/health`                 | `db`, `sip`, `config`                        |
| `calllog/config.py`   | TOML → Dataclasses                                  | `sip` (für `Account`)                        |
| `calllog/__main__.py` | verdrahtet alles, ein asyncio-Loop                  | alles                                        |

- `sip.py` kennt die Datenbank **nicht** – es schreibt nur über das `CallSink`-Protocol.

  Diese Trennung beibehalten (Tests nutzen eigene Sinks).
- Alles läuft in **einem** asyncio-Loop. Keine blockierenden Aufrufe (Netzwerk, `time.sleep`)

  im SIP-Pfad; SQLite-Zugriffe sind kurz und per Lock geschützt – das ist bewusst so akzeptiert.

## Goldene Regeln (nicht verhandelbar)

1. **Niemals einen Anruf annehmen.** Auf INVITE gibt es nur `100`, `180` und eine finale

   Fehlerantwort (`487`/`480`/`403`/`404`). Ein `200 OK` auf INVITE würde echten Anrufern
   die Leitung wegnehmen. Jede Änderung an `_on_invite`/`_finish` daraufhin prüfen.
2. **Keine echten Zugangsdaten** in Code, Tests, Commits, Logs oder Beispielen.

   `config.toml` und `*.db` sind gitignored und bleiben es. Testdaten wie in
   `tests/test_calllog.py` (`0891234567`, `s3cret`) verwenden.
3. **Keine Telefonnummern/Anruferdaten aus `calls.db` auslesen oder ausgeben**, außer der

   Nutzer bittet ausdrücklich darum – das sind personenbezogene Daten.
4. **Kein Netzwerkzugriff auf den echten SIP-Server** (`tel.t-online.de`) aus Tests oder

   Experimenten. Für SIP-Verhalten den `FakeRegistrar` in den Tests erweitern.
5. **`/health` bleibt ohne Login erreichbar und ohne Details** (keine Fehlertexte, IPs, Nummern).

## SIP-spezifische Best Practices

- **UDP ist verlustbehaftet:** Jede neue Request/Response-Logik braucht Retransmission

  (`_transaction` für ausgehende Requests, `last_response`-Wiederholung für eingehende) und
  muss Duplikate idempotent behandeln (gleiche `Call-ID` ⇒ kein zweiter DB-Eintrag).
- **Header-Zugriff immer über `SipMessage.get()/get_all()`** – die normalisieren Groß-/Kleinschreibung

  und Kompaktformen (`f` → `from`, `i` → `call-id` …). Nie Rohtext parsen.
- **Rufnummern nur über `normalize_number()`** speichern und vergleichen (`_match_key()` für

  Konto-Zuordnung). Keine zweite Normalisierungslogik einführen.
- **Status-Werte** sind die Schlüssel in `db.STATUSES`. Neuer Status ⇒ dort eintragen

  (deutsches Label), in `classify_cancel()` ableiten, Test ergänzen, REQUIREMENTS.md §3.4 anpassen.
- **NAT:** Contact-Adresse immer aus `acc.public_addr or (local_ip, local_port)` bilden –

  nicht direkt die lokale IP verwenden.
- Bei Protokollfragen RFC 3261 (SIP), 3263 (Server-Lookup), 3581 (rport), 7616 (Digest) beachten

  und im Code-Kommentar referenzieren, wenn vom Standard abgewichen wird.

## Datenbank

- Schema steht in `db.SCHEMA` und wird nur per `CREATE TABLE IF NOT EXISTS` angelegt –

  **es gibt keine Migrationen**. Neue Spalten daher nur mit einem idempotenten
  `ALTER TABLE … ADD COLUMN` (vorher per `PRAGMA table_info` prüfen) und nullable/mit Default,
  damit bestehende Produktions-DBs weiterlaufen. Niemals Spalten umbenennen oder löschen.
- Zeitstempel immer als ISO-8601 **UTC** speichern (`utcnow()`); Umrechnung in die lokale

  Zeitzone ausschließlich in `web.py`.
- SQL immer parametrisiert (`?`). Dynamisch erzeugt werden dürfen nur Platzhalterlisten,

  nie Werte.
- Jeder DB-Zugriff innerhalb von `with self._lock:`.

## Web-Portal

- Templates laufen mit `autoescape=True` – kein `|safe` auf Daten aus SIP-Headern

  (Anrufername ist vom Anrufer kontrolliert ⇒ XSS-Risiko).
- Neue Filter in `Filters` aufnehmen **und** in `query_string()`, damit URL, CSV-Export und

  `/api/calls` konsistent bleiben.
- UI-Texte sind Deutsch. Keine externen CDNs/Fonts – das Portal läuft oft ohne Internet im LAN.
- Bei Änderungen an `static/style.css` greift Cache-Busting über `?v={{ version }}` –

  ggf. Version erhöhen.

## Konfiguration

Neue Option ⇒ an **allen** diesen Stellen:
1. Dataclass in `config.py` (mit sinnvollem Default; unbekannte Keys werden abgelehnt)
2. Durchreichen in `__main__.py`
3. `config.example.toml` mit Kommentar
4. README-Abschnitt bzw. REQUIREMENTS.md, falls nutzerrelevant

Bestehende Configs müssen ohne Änderung weiter starten (abwärtskompatibel).

## Tests

- Jede Verhaltensänderung braucht einen Test in `tests/test_calllog.py`; Tests laufen offline

  und ohne Root (zufällige Ports, `CallStore(":memory:")`).
- Reine Parser/Helfer ⇒ einfache `unittest.TestCase`-Methoden.
- SIP-Abläufe ⇒ End-to-End über `FakeRegistrar` + `IsolatedAsyncioTestCase`.
- Keine `sleep`-basierten Wartezeiten, wo ein Future/Event möglich ist; Timeouts in Tests klein halten.

## Versionierung & Release

- Version steht **doppelt**: `pyproject.toml` und `calllog/__init__.py` – immer beide ändern.
- Abhängigkeiten minimal halten; neue Pakete nur mit guter Begründung in `pyproject.toml`

  (Ziel: läuft in einem 256-MB-LXC).
- Deploy-Skripte (`deploy/*.sh`) müssen idempotent bleiben: erneutes Ausführen = Update,

  `/etc/calllog/config.toml` und `/var/lib/calllog/` werden nie überschrieben.

## Git

- Generierte Dateien nicht committen (`*.egg-info/`, `.venv/`, `__pycache__/`, `*.db`, `.DS_Store`).
- Kleine, thematisch abgegrenzte Commits; Commit-Messages auf Deutsch oder Englisch, aber einheitlich.
- Vor dem Commit: Tests grün, `git status` auf versehentlich hinzugefügte Configs/DBs prüfen.

## Checkliste vor „fertig“

- [ ] Tests laufen grün
- [ ] Kein `200 OK` auf INVITE möglich
- [ ] Keine Secrets / echten Nummern im Diff
- [ ] Neue Config-Optionen in `config.example.toml` dokumentiert
- [ ] DB-Änderung abwärtskompatibel
- [ ] REQUIREMENTS.md / README bei Verhaltensänderungen aktualisiert