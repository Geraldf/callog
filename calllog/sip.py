"""Minimaler SIP-User-Agent (UDP) für die Anrufprotokollierung.

Unterstützt:
  * REGISTER mit Digest-Authentifizierung (MD5 / SHA-256, qop=auth)
  * NAT-Erkennung über Via received/rport + CRLF-Keepalives
  * Eingehende INVITEs: 100 Trying, 180 Ringing – der Anruf wird NIE angenommen.
    Klingelt parallel ein anderes Telefon (Fritzbox, Zoiper, ...), kann es den
    Anruf ganz normal annehmen. Wir bekommen dann ein CANCEL und speichern den
    Ausgang (verpasst / woanders angenommen / abgelehnt).
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import re
import secrets
import socket
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Protocol

log = logging.getLogger("calllog.sip")

ALLOW = "INVITE, ACK, CANCEL, BYE, OPTIONS, NOTIFY"

_COMPACT = {
    "v": "via",
    "f": "from",
    "t": "to",
    "i": "call-id",
    "m": "contact",
    "l": "content-length",
    "c": "content-type",
    "k": "supported",
    "o": "event",
}


def _hname(name: str) -> str:
    n = name.strip().lower()
    return _COMPACT.get(n, n)


# --------------------------------------------------------------------------- #
# Nachrichten
# --------------------------------------------------------------------------- #
class SipMessage:
    def __init__(self, first_line: str, headers: list[tuple[str, str]] | None = None, body: bytes = b""):
        self.first_line = first_line
        self.headers: list[tuple[str, str]] = list(headers or [])
        self.body = body

    @classmethod
    def parse(cls, data: bytes) -> "SipMessage":
        head, sep, body = data.partition(b"\r\n\r\n")
        if not sep:
            head, sep, body = data.partition(b"\n\n")
        lines = head.decode("utf-8", "replace").replace("\r\n", "\n").split("\n")
        first = lines[0].strip()
        if not first or (" " not in first):
            raise ValueError("keine SIP-Nachricht")
        headers: list[tuple[str, str]] = []
        for line in lines[1:]:
            if not line:
                continue
            if line[0] in " \t" and headers:  # Header-Folding
                n, v = headers[-1]
                headers[-1] = (n, v + " " + line.strip())
                continue
            name, _, value = line.partition(":")
            headers.append((name.strip(), value.strip()))
        msg = cls(first, headers, body)
        cl = msg.get("content-length")
        if cl and cl.strip().isdigit():
            msg.body = body[: int(cl)]
        return msg

    # ---- Startzeile
    @property
    def is_request(self) -> bool:
        return not self.first_line.upper().startswith("SIP/")

    @property
    def method(self) -> str:
        return self.first_line.split(" ", 1)[0].upper() if self.is_request else ""

    @property
    def uri(self) -> str:
        parts = self.first_line.split(" ")
        return parts[1] if self.is_request and len(parts) > 1 else ""

    @property
    def status(self) -> int:
        if self.is_request:
            return 0
        try:
            return int(self.first_line.split(" ")[1])
        except (IndexError, ValueError):
            return 0

    @property
    def reason(self) -> str:
        parts = self.first_line.split(" ", 2)
        return parts[2] if len(parts) > 2 else ""

    # ---- Header
    def get(self, name: str) -> str | None:
        key = _hname(name)
        for n, v in self.headers:
            if _hname(n) == key:
                return v
        return None

    def get_all(self, name: str) -> list[str]:
        key = _hname(name)
        return [v for n, v in self.headers if _hname(n) == key]

    def add(self, name: str, value: str) -> "SipMessage":
        self.headers.append((name, value))
        return self

    def to_bytes(self) -> bytes:
        out = [self.first_line]
        out += [f"{n}: {v}" for n, v in self.headers if _hname(n) != "content-length"]
        out.append(f"Content-Length: {len(self.body)}")
        return ("\r\n".join(out) + "\r\n\r\n").encode() + self.body


# --------------------------------------------------------------------------- #
# Parser-Helfer
# --------------------------------------------------------------------------- #
def parse_params(s: str) -> dict[str, str]:
    """';a=b;c' -> {'a': 'b', 'c': ''} (Schlüssel klein geschrieben)."""
    out: dict[str, str] = {}
    for part in s.split(";"):
        part = part.strip()
        if not part:
            continue
        k, _, v = part.partition("=")
        out[k.strip().lower()] = v.strip().strip('"')
    return out


def parse_name_addr(value: str) -> tuple[str, str, dict[str, str]]:
    """'"Max" <sip:+49..@host;user=phone>;tag=x' -> (display, uri, header-params)."""
    value = (value or "").strip()
    if "<" in value and ">" in value:
        display = value[: value.index("<")].strip().strip('"').strip()
        uri = value[value.index("<") + 1 : value.index(">")]
        params = parse_params(value[value.index(">") + 1 :])
    else:
        display = ""
        uri, _, rest = value.partition(";")
        params = parse_params(rest)
    return display, uri.strip(), params


def uri_user(uri: str) -> str:
    """User-Teil einer SIP-URI (ohne Parameter)."""
    uri = (uri or "").strip()
    if ":" in uri:
        uri = uri.split(":", 1)[1]
    if "@" not in uri:
        return ""
    return urllib.parse.unquote(uri.split("@", 1)[0].split(";", 1)[0])


def top_via(msg: SipMessage) -> tuple[str, dict[str, str]]:
    vias = msg.get_all("via")
    if not vias:
        return "", {}
    first = vias[0].split(",")[0].strip()
    sent_by, _, params = first.partition(";")
    return sent_by.strip(), parse_params(params)


def parse_auth(header: str) -> dict[str, str]:
    header = re.sub(r"^\s*Digest\s+", "", header or "", flags=re.I)
    return {
        m.group(1).lower(): (m.group(3) if m.group(3) is not None else m.group(4))
        for m in re.finditer(r'(\w+)\s*=\s*("([^"]*)"|([^,\s]+))', header)
    }


def build_authorization(challenge: dict[str, str], method: str, uri: str, username: str,
                        password: str, nc: int = 1, cnonce: str | None = None) -> str:
    algo = (challenge.get("algorithm") or "MD5").upper()
    base = algo.removesuffix("-SESS")
    hfun = {"MD5": hashlib.md5, "SHA-256": hashlib.sha256}.get(base)
    if hfun is None:
        raise ValueError(f"Digest-Algorithmus {algo} nicht unterstützt")

    def H(s: str) -> str:
        return hfun(s.encode()).hexdigest()

    realm, nonce = challenge.get("realm", ""), challenge.get("nonce", "")
    cnonce = cnonce or secrets.token_hex(8)
    ha1 = H(f"{username}:{realm}:{password}")
    if algo.endswith("-SESS"):
        ha1 = H(f"{ha1}:{nonce}:{cnonce}")
    ha2 = H(f"{method}:{uri}")
    qops = [q.strip().lower() for q in challenge.get("qop", "").split(",") if q.strip()]
    parts = [f'username="{username}"', f'realm="{realm}"', f'nonce="{nonce}"', f'uri="{uri}"']
    if "auth" in qops:
        ncs = f"{nc:08x}"
        resp = H(f"{ha1}:{nonce}:{ncs}:{cnonce}:auth:{ha2}")
        parts += [f'response="{resp}"', f"algorithm={algo}", f'cnonce="{cnonce}"', "qop=auth", f"nc={ncs}"]
    else:
        resp = H(f"{ha1}:{nonce}:{ha2}")
        parts += [f'response="{resp}"', f"algorithm={algo}"]
    if "opaque" in challenge:
        parts.append(f'opaque="{challenge["opaque"]}"')
    return "Digest " + ", ".join(parts)


def normalize_number(raw: str, country_code: str = "49") -> str:
    """'+4989123' -> '089123', '0049..' -> '0..', '+33..' -> '0033..'."""
    s = urllib.parse.unquote(raw or "").split(";")[0].strip()
    digits = re.sub(r"[\s\-/().]", "", s)
    if not re.fullmatch(r"\+?\d+", digits):
        return s
    if digits.startswith("+" + country_code):
        return "0" + digits[1 + len(country_code):]
    if digits.startswith("00" + country_code):
        return "0" + digits[2 + len(country_code):]
    if digits.startswith("+"):
        return "00" + digits[1:]
    return digits


def _match_key(raw: str) -> str:
    n = normalize_number(raw).lower()
    return n.lstrip("0") if n.isdigit() else n


_ANON = {"anonymous", "unknown", "restricted", "unavailable", "private", ""}


@dataclass
class CallerInfo:
    number: str | None
    name: str | None
    uri: str
    asserted: str | None


def caller_info(req: SipMessage, country_code: str = "49") -> CallerInfo:
    display, uri, _ = parse_name_addr(req.get("from") or "")
    pai = req.get("p-asserted-identity")
    privacy = (req.get("privacy") or "").lower()
    user = uri_user(uri)
    anonymous = user.lower() in _ANON or "anonymous.invalid" in uri.lower()
    if anonymous and pai and "id" not in privacy and "header" not in privacy:
        _, pai_uri, _ = parse_name_addr(pai)
        if pai_uri.lower().startswith("tel:"):
            user = pai_uri[4:].split(";")[0]
        else:
            user = uri_user(pai_uri)
        anonymous = user.lower() in _ANON
    number = None if anonymous else normalize_number(user, country_code)
    name = display if display and display.lower() not in _ANON and display != user else None
    return CallerInfo(number=number, name=name, uri=uri, asserted=pai)


def classify_cancel(reason: str | None) -> str:
    r = (reason or "").lower().replace(" ", "")
    if "cause=200" in r or "elsewhere" in r:
        return "answered_elsewhere"
    if any(f"cause={c}" in r for c in ("600", "603", "486")) or "declined" in r or "busy" in r:
        return "declined"
    return "missed"


def split_hostport(value: str, default_port: int = 5060) -> tuple[str, int]:
    value = value.strip()
    if value.startswith("["):  # IPv6
        host, _, rest = value[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else default_port
    if value.count(":") == 1:
        host, port = value.split(":")
        return host, int(port)
    return value, default_port


def has_explicit_port(value: str) -> bool:
    value = value.strip()
    if value.startswith("["):
        return "]:" in value
    return value.count(":") == 1


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


async def _srv_lookup(host: str) -> list[tuple[str, int]]:
    """SRV-Ziele für _sip._udp.<host>, nach Priorität (und Gewicht) sortiert; leer, wenn keine."""
    import dns.asyncresolver
    import dns.exception

    try:
        answer = await dns.asyncresolver.resolve(f"_sip._udp.{host}", "SRV", lifetime=5)
    except dns.exception.DNSException:
        return []
    records = sorted(answer, key=lambda r: (r.priority, -r.weight))
    return [(str(r.target).rstrip("."), r.port) for r in records]


def _token(n: int = 10) -> str:
    return secrets.token_hex(n)


# --------------------------------------------------------------------------- #
# Datenmodell
# --------------------------------------------------------------------------- #
class CallSink(Protocol):
    def call_started(self, *, call_id: str, account: str, called_number: str | None,
                     caller: CallerInfo) -> int: ...

    def call_ended(self, row_id: int, status: str, detail: str | None) -> None: ...


@dataclass
class Account:
    label: str
    user: str
    password: str
    domain: str
    auth_user: str | None = None
    registrar: str | None = None
    number: str | None = None
    expires: int = 600
    # Laufzeitzustand
    status: str = "init"
    last_error: str | None = None
    registered_at: float | None = None
    expires_at: float | None = None
    server_addr: tuple[str, int] | None = None
    public_addr: tuple[str, int] | None = None
    call_id: str = field(default_factory=lambda: _token(12))
    from_tag: str = field(default_factory=lambda: _token(6))
    cseq: int = 0


@dataclass
class _IncomingCall:
    call_id: str
    invite: SipMessage
    addr: tuple[str, int]
    to_tag: str
    account: Account
    row_id: int
    last_response: bytes = b""
    final_sent: bool = False
    acked: bool = False
    tasks: list[asyncio.Task] = field(default_factory=list)


class RegistrationError(Exception):
    pass


class _Proto(asyncio.DatagramProtocol):
    def __init__(self, ua: "SipUserAgent"):
        self.ua = ua

    def datagram_received(self, data: bytes, addr) -> None:
        try:
            self.ua._on_datagram(data, addr)
        except Exception:  # pragma: no cover - darf den Socket nie killen
            log.exception("Fehler bei der Verarbeitung eines SIP-Pakets von %s", addr)

    def error_received(self, exc: Exception) -> None:
        log.debug("UDP-Fehler: %s", exc)


# --------------------------------------------------------------------------- #
# User Agent
# --------------------------------------------------------------------------- #
class SipUserAgent:
    def __init__(self, accounts: list[Account], sink: CallSink, *, local_port: int = 5070,
                 local_ip: str | None = None, user_agent: str = "SIP-CallLog/1.0",
                 nat_contact: bool = True, keepalive_interval: float = 20.0,
                 max_ring_seconds: float = 300.0, allowed_networks: list[str] | None = None,
                 country_code: str = "49"):
        self.accounts = accounts
        self.sink = sink
        self.local_port = local_port
        self.local_ip = local_ip
        self.user_agent = user_agent
        self.nat_contact = nat_contact
        self.keepalive_interval = keepalive_interval
        self.max_ring_seconds = max_ring_seconds
        self.allowed_networks = [ipaddress.ip_network(n, strict=False) for n in (allowed_networks or [])]
        self.country_code = country_code
        self.transport: asyncio.DatagramTransport | None = None
        self._pending: dict[str, asyncio.Future] = {}
        self._calls: dict[str, _IncomingCall] = {}
        self._tasks: list[asyncio.Task] = []

    # ---------------------------------------------------------------- Lifecycle
    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self.transport, _ = await loop.create_datagram_endpoint(
            lambda: _Proto(self), local_addr=("0.0.0.0", self.local_port))
        self.local_port = self.transport.get_extra_info("sockname")[1]
        log.info("SIP lauscht auf UDP-Port %s", self.local_port)
        for acc in self.accounts:
            self._tasks.append(asyncio.create_task(self._registration_loop(acc), name=f"reg-{acc.label}"))
        self._tasks.append(asyncio.create_task(self._keepalive_loop(), name="keepalive"))

    async def stop(self) -> None:
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        unreg = [self._register(a, 0) for a in self.accounts if a.status == "registered"]
        if unreg:
            try:
                await asyncio.wait_for(asyncio.gather(*unreg, return_exceptions=True), 4)
            except asyncio.TimeoutError:
                pass
        for call in list(self._calls.values()):
            for t in call.tasks:
                t.cancel()
        if self.transport:
            self.transport.close()
        for a in self.accounts:
            a.status = "stopped"

    # ---------------------------------------------------------------- Transport
    def _send(self, data: bytes | SipMessage, addr: tuple[str, int]) -> None:
        if isinstance(data, SipMessage):
            data = data.to_bytes()
        if self.transport:
            self.transport.sendto(data, addr)

    def _local_ip_for(self, addr: tuple[str, int]) -> str:
        if self.local_ip:
            return self.local_ip
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(addr)
            return s.getsockname()[0]
        finally:
            s.close()

    async def _resolve(self, host: str, port: int) -> tuple[str, int]:
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_DGRAM)
        if not infos:
            raise RegistrationError(f"DNS: {host} nicht auflösbar")
        return infos[0][4][0], infos[0][4][1]

    async def _resolve_sip(self, host: str, port: int, explicit_port: bool) -> tuple[str, int]:
        """SIP-Server finden wie ein Telefon (RFC 3263): erst SRV _sip._udp.<host>, dann A-Record.

        Die Telekom (tel.t-online.de) hat keinen A-Record, nur SRV-Einträge.
        """
        if not explicit_port and not _is_ip(host):
            for srv_host, srv_port in await _srv_lookup(host):
                try:
                    addr = await self._resolve(srv_host, srv_port)
                    log.debug("SRV %s → %s:%s (%s)", host, srv_host, srv_port, addr[0])
                    return addr
                except (OSError, RegistrationError):
                    continue
        try:
            return await self._resolve(host, port)
        except socket.gaierror as e:
            raise RegistrationError(f"DNS: {host} nicht auflösbar (weder SRV noch A-Record): {e}") from e

    def _on_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        if not data.strip():
            return  # CRLF-Keepalive
        try:
            msg = SipMessage.parse(data)
        except Exception:
            log.debug("Unlesbares Paket von %s verworfen", addr)
            return
        if msg.is_request:
            self._handle_request(msg, addr)
        else:
            _, params = top_via(msg)
            fut = self._pending.get(params.get("branch", ""))
            if fut and not fut.done() and msg.status >= 200:
                fut.set_result(msg)

    async def _transaction(self, msg: SipMessage, branch: str, addr: tuple[str, int],
                           timeout: float = 32.0) -> SipMessage:
        """Sendet einen Request mit UDP-Retransmissions (Timer E/F) und wartet auf die finale Antwort."""
        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()
        self._pending[branch] = fut
        data = msg.to_bytes()
        interval, deadline = 0.5, loop.time() + timeout
        try:
            while True:
                self._send(data, addr)
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise RegistrationError(f"Keine Antwort von {addr[0]}:{addr[1]}")
                try:
                    return await asyncio.wait_for(asyncio.shield(fut), min(interval, remaining))
                except asyncio.TimeoutError:
                    interval = min(interval * 2, 4.0)
        finally:
            self._pending.pop(branch, None)

    # ---------------------------------------------------------------- Registrierung
    async def _register(self, acc: Account, expires: int) -> int:
        target = acc.registrar or acc.domain
        host, port = split_hostport(target)
        addr = await self._resolve_sip(host, port, explicit_port=has_explicit_port(target))
        acc.server_addr = addr
        local_ip = self._local_ip_for(addr)
        req_uri = f"sip:{acc.domain}"
        auth: tuple[str, str] | None = None
        challenged = 0
        for _ in range(6):
            acc.cseq += 1
            branch = "z9hG4bK" + _token(8)
            c_host, c_port = acc.public_addr or (local_ip, self.local_port)
            msg = SipMessage(f"REGISTER {req_uri} SIP/2.0")
            msg.add("Via", f"SIP/2.0/UDP {local_ip}:{self.local_port};branch={branch};rport")
            msg.add("Max-Forwards", "70")
            msg.add("From", f"<sip:{acc.user}@{acc.domain}>;tag={acc.from_tag}")
            msg.add("To", f"<sip:{acc.user}@{acc.domain}>")
            msg.add("Call-ID", acc.call_id)
            msg.add("CSeq", f"{acc.cseq} REGISTER")
            msg.add("Contact", f"<sip:{acc.user}@{c_host}:{c_port}>")
            msg.add("Expires", str(expires))
            msg.add("Allow", ALLOW)
            msg.add("User-Agent", self.user_agent)
            if auth:
                msg.add(*auth)
            resp = await self._transaction(msg, branch, addr)

            # NAT: öffentliche Adresse aus received/rport übernehmen (auch aus 401)
            if self.nat_contact and expires > 0:
                _, vp = top_via(resp)
                if vp.get("received") or vp.get("rport"):
                    pub = (vp.get("received") or local_ip,
                           int(vp["rport"]) if vp.get("rport", "").isdigit() else self.local_port)
                    if pub != (c_host, c_port) and pub != acc.public_addr:
                        log.info("[%s] NAT erkannt, öffentliche Adresse %s:%s", acc.label, *pub)
                        acc.public_addr = pub
                        if resp.status < 300:
                            # Binding mit privater Adresse – mit korrektem Contact neu registrieren
                            auth = None
                            continue

            if resp.status in (401, 407):
                hdr = resp.get("www-authenticate" if resp.status == 401 else "proxy-authenticate") or ""
                ch = parse_auth(hdr)
                challenged += 1
                if challenged > 2 and ch.get("stale", "").lower() != "true":
                    raise RegistrationError("Authentifizierung fehlgeschlagen (Benutzer/Passwort prüfen)")
                name = "Authorization" if resp.status == 401 else "Proxy-Authorization"
                auth = (name, build_authorization(ch, "REGISTER", req_uri, acc.auth_user or acc.user, acc.password))
                continue
            if resp.status == 423:
                expires = int(resp.get("min-expires") or expires * 2)
                continue
            if 200 <= resp.status < 300:
                return self._granted_expires(resp, expires)
            raise RegistrationError(f"{resp.status} {resp.reason}")
        raise RegistrationError("Registrierung: zu viele Versuche")

    @staticmethod
    def _granted_expires(resp: SipMessage, requested: int) -> int:
        if requested == 0:
            return 0
        for c in resp.get_all("contact"):
            for single in c.split(","):
                _, _, params = parse_name_addr(single)
                if params.get("expires", "").isdigit():
                    return int(params["expires"])
        e = resp.get("expires")
        return int(e) if e and e.isdigit() else requested

    async def _registration_loop(self, acc: Account) -> None:
        backoff = 15
        while True:
            try:
                acc.status = "registering"
                granted = await self._register(acc, acc.expires)
                now = time.time()
                if acc.registered_at is None or acc.last_error:
                    log.info("[%s] registriert (%ss)", acc.label, granted)
                acc.status, acc.last_error = "registered", None
                acc.registered_at, acc.expires_at = now, now + granted
                backoff = 15
                await asyncio.sleep(max(15.0, granted / 2))
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                acc.status, acc.last_error = "error", str(e) or e.__class__.__name__
                log.warning("[%s] Registrierung fehlgeschlagen: %s – neuer Versuch in %ss",
                            acc.label, acc.last_error, backoff)
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 300)

    async def _keepalive_loop(self) -> None:
        while True:
            await asyncio.sleep(self.keepalive_interval)
            for acc in self.accounts:
                if acc.status == "registered" and acc.server_addr:
                    self._send(b"\r\n\r\n", acc.server_addr)

    # ---------------------------------------------------------------- Eingehend
    def _response(self, req: SipMessage, code: int, text: str, to_tag: str | None = None,
                  extra: list[tuple[str, str]] | None = None) -> SipMessage:
        r = SipMessage(f"SIP/2.0 {code} {text}")
        for v in req.get_all("via"):
            r.add("Via", v)
        r.add("From", req.get("from") or "")
        to = req.get("to") or ""
        if to_tag and "tag" not in parse_name_addr(to)[2]:
            to += f";tag={to_tag}"
        r.add("To", to)
        r.add("Call-ID", req.get("call-id") or "")
        r.add("CSeq", req.get("cseq") or "")
        for n, v in extra or []:
            r.add(n, v)
        r.add("Server", self.user_agent)
        return r

    def _handle_request(self, req: SipMessage, addr: tuple[str, int]) -> None:
        m = req.method
        if m == "INVITE":
            self._on_invite(req, addr)
        elif m == "CANCEL":
            self._on_cancel(req, addr)
        elif m == "ACK":
            call = self._calls.get(req.get("call-id") or "")
            if call:
                call.acked = True
        elif m in ("OPTIONS", "NOTIFY", "BYE"):
            extra = [("Allow", ALLOW), ("Accept", "application/sdp")] if m == "OPTIONS" else None
            self._send(self._response(req, 200, "OK", extra=extra), addr)
        else:
            self._send(self._response(req, 405, "Method Not Allowed", extra=[("Allow", ALLOW)]), addr)

    def _source_allowed(self, ip: str) -> bool:
        if not self.allowed_networks:
            return True
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in self.allowed_networks)

    def _match_account(self, req: SipMessage) -> Account | None:
        candidates = {_match_key(uri_user(req.uri)),
                      _match_key(uri_user(parse_name_addr(req.get("to") or "")[1]))} - {""}
        for acc in self.accounts:
            keys = {_match_key(acc.user)} | ({_match_key(acc.number)} if acc.number else set())
            if candidates & keys:
                return acc
        return None

    def _on_invite(self, req: SipMessage, addr: tuple[str, int]) -> None:
        call_id = req.get("call-id") or ""
        existing = self._calls.get(call_id)
        if existing:  # Retransmission oder Re-INVITE
            if existing.last_response:
                self._send(existing.last_response, addr)
            return
        if not self._source_allowed(addr[0]):
            log.warning("INVITE von nicht erlaubter Quelle %s verworfen", addr[0])
            self._send(self._response(req, 403, "Forbidden"), addr)
            return
        acc = self._match_account(req)
        if acc is None:
            log.warning("INVITE für unbekanntes Ziel %s (von %s) abgewiesen", req.uri, addr[0])
            self._send(self._response(req, 404, "Not Found"), addr)
            return

        self._send(self._response(req, 100, "Trying"), addr)
        info = caller_info(req, self.country_code)
        called_raw = uri_user(parse_name_addr(req.get("to") or "")[1])
        called = normalize_number(called_raw, self.country_code) if called_raw else (acc.number or acc.user)
        row_id = self.sink.call_started(call_id=call_id, account=acc.label, called_number=called, caller=info)
        call = _IncomingCall(call_id=call_id, invite=req, addr=addr, to_tag=_token(6), account=acc, row_id=row_id)
        self._calls[call_id] = call
        c_host, c_port = acc.public_addr or (self._local_ip_for(addr), self.local_port)
        ringing = self._response(req, 180, "Ringing", call.to_tag,
                                 extra=[("Contact", f"<sip:{acc.user}@{c_host}:{c_port}>"), ("Allow", ALLOW)])
        call.last_response = ringing.to_bytes()
        self._send(call.last_response, addr)
        call.tasks.append(asyncio.get_running_loop().create_task(self._ring_timeout(call)))
        log.info("[%s] Anruf von %s%s an %s", acc.label, info.number or "unbekannt",
                 f" ({info.name})" if info.name else "", called)

    def _on_cancel(self, req: SipMessage, addr: tuple[str, int]) -> None:
        call = self._calls.get(req.get("call-id") or "")
        if not call:
            self._send(self._response(req, 481, "Call/Transaction Does Not Exist"), addr)
            return
        self._send(self._response(req, 200, "OK", call.to_tag), addr)
        if not call.final_sent:
            reason = req.get("reason")
            self._finish(call, 487, "Request Terminated", classify_cancel(reason), reason)

    async def _ring_timeout(self, call: _IncomingCall) -> None:
        await asyncio.sleep(self.max_ring_seconds)
        if not call.final_sent:
            self._finish(call, 480, "Temporarily Unavailable", "missed", "Timeout (kein CANCEL empfangen)")

    def _finish(self, call: _IncomingCall, code: int, text: str, status: str, detail: str | None) -> None:
        call.final_sent = True
        call.last_response = self._response(call.invite, code, text, call.to_tag).to_bytes()
        try:
            self.sink.call_ended(call.row_id, status, detail)
        except Exception:
            log.exception("Konnte Anrufende nicht speichern")
        current = asyncio.current_task()
        for t in call.tasks:
            if t is not current:
                t.cancel()
        call.tasks.append(asyncio.get_running_loop().create_task(self._retransmit_final(call)))
        log.info("[%s] Anruf beendet: %s%s", call.account.label, status, f" ({detail})" if detail else "")

    async def _retransmit_final(self, call: _IncomingCall) -> None:
        interval, elapsed = 0.5, 0.0
        while not call.acked and elapsed < 32:
            self._send(call.last_response, call.addr)
            await asyncio.sleep(interval)
            elapsed += interval
            interval = min(interval * 2, 4.0)
        # Eintrag noch kurz halten, um verspätete Retransmissions abzufangen
        await asyncio.sleep(32)
        self._calls.pop(call.call_id, None)
