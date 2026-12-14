"""Tests: Parser/Helfer + End-to-End gegen einen simulierten Telekom-Registrar."""

import asyncio
import unittest

from fastapi.testclient import TestClient

from calllog.config import WebSettings
from calllog.db import CallStore
from calllog.sip import (Account, SipMessage, SipUserAgent, build_authorization, caller_info,
                         classify_cancel, normalize_number, parse_auth, parse_name_addr, top_via)
from calllog.web import create_app

USER, AUTH_USER, PASSWORD, DOMAIN = "0891234567", "anonymous@t-online.de", "s3cret", "tel.t-online.de"


class HelperTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_number("+4930123456"), "030123456")
        self.assertEqual(normalize_number("004930123456"), "030123456")
        self.assertEqual(normalize_number("+33123"), "0033123")
        self.assertEqual(normalize_number("%2B49891;user=phone"), "0891")
        self.assertEqual(normalize_number("alice"), "alice")

    def test_name_addr(self):
        d, u, p = parse_name_addr('"Max Muster" <sip:+4930123@tel.t-online.de;user=phone>;tag=abc')
        self.assertEqual((d, u, p["tag"]), ("Max Muster", "sip:+4930123@tel.t-online.de;user=phone", "abc"))

    def test_caller_info(self):
        m = SipMessage("INVITE sip:x@y SIP/2.0")
        m.add("From", '"Oma" <sip:+4930999@tel.t-online.de;user=phone>;tag=1')
        info = caller_info(m)
        self.assertEqual((info.number, info.name), ("030999", "Oma"))
        anon = SipMessage("INVITE sip:x@y SIP/2.0").add("From", '"Anonymous" <sip:anonymous@anonymous.invalid>;tag=1')
        anon.add("Privacy", "id")
        anon.add("P-Asserted-Identity", "<sip:+4930111@tel.t-online.de>")
        self.assertIsNone(caller_info(anon).number)

    def test_classify(self):
        self.assertEqual(classify_cancel('SIP;cause=200;text="Call completed elsewhere"'), "answered_elsewhere")
        self.assertEqual(classify_cancel('SIP;cause=603;text="Declined"'), "declined")
        self.assertEqual(classify_cancel(None), "missed")

    def test_parse_compact_and_folding(self):
        raw = (b"SIP/2.0 200 OK\r\nv: SIP/2.0/UDP 1.2.3.4:5070;branch=z9hG4bKx;received=9.9.9.9;rport=4000\r\n"
               b"i: abc\r\nSubject: a\r\n b\r\nl: 0\r\n\r\n")
        m = SipMessage.parse(raw)
        self.assertEqual(m.get("call-id"), "abc")
        self.assertEqual(m.get("subject"), "a b")
        self.assertEqual(top_via(m)[1]["rport"], "4000")


class FakeRegistrar(asyncio.DatagramProtocol):
    """Simuliert den Telekom-Registrar: 401-Challenge, Digest-Prüfung, NAT via received/rport."""

    def __init__(self):
        self.nonce = "abc123nonce"
        self.contact = None
        self.ua_addr = None
        self.registered = asyncio.Event()
        self.inbox: asyncio.Queue = asyncio.Queue()
        self.auth_ok = False

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if not data.strip():
            return
        m = SipMessage.parse(data)
        if not m.is_request:
            self.inbox.put_nowait(m)
            return
        if m.method != "REGISTER":
            self.inbox.put_nowait(m)
            return
        r = SipMessage("SIP/2.0 401 Unauthorized")
        via = m.get("via") + f";received={addr[0]}".replace(";rport", f";rport={addr[1]}")
        for h in ("From", "To", "Call-ID", "CSeq"):
            r.add(h, m.get(h))
        r.headers.insert(0, ("Via", via))
        auth = m.get("authorization")
        if auth:
            given = parse_auth(auth)
            expected = parse_auth(build_authorization(
                {"realm": DOMAIN, "nonce": self.nonce, "qop": "auth"}, "REGISTER", given["uri"],
                AUTH_USER, PASSWORD, nc=int(given["nc"], 16), cnonce=given["cnonce"]))
            if given["response"] == expected["response"] and given["username"] == AUTH_USER:
                self.auth_ok = True
                r.first_line = "SIP/2.0 200 OK"
                self.contact = parse_name_addr(m.get("contact"))[1]
                r.add("Contact", f"<{self.contact}>;expires=120")
                self.ua_addr = addr
                self.registered.set()
        else:
            r.add("WWW-Authenticate", f'Digest realm="{DOMAIN}", nonce="{self.nonce}", algorithm=MD5, qop="auth"')
        self.transport.sendto(r.to_bytes(), addr)

    # ---- Anrufsimulation
    def invite(self, call_id, from_hdr):
        m = SipMessage(f"INVITE {self.contact} SIP/2.0")
        m.add("Via", f"SIP/2.0/UDP 127.0.0.1:{self.transport.get_extra_info('sockname')[1]};branch=z9hG4bK{call_id}")
        m.add("From", from_hdr)
        m.add("To", f"<sip:+49{USER[1:]}@{DOMAIN};user=phone>")
        m.add("Call-ID", call_id)
        m.add("CSeq", "1 INVITE")
        m.body = b"v=0\r\n"
        m.add("Content-Type", "application/sdp")
        self.transport.sendto(m.to_bytes(), self.ua_addr)
        return m

    def cancel(self, invite, reason=None):
        c = SipMessage(invite.first_line.replace("INVITE", "CANCEL", 1))
        for h in ("Via", "From", "To", "Call-ID"):
            c.add(h, invite.get(h))
        c.add("CSeq", "1 CANCEL")
        if reason:
            c.add("Reason", reason)
        self.transport.sendto(c.to_bytes(), self.ua_addr)

    def ack(self, invite, resp):
        a = SipMessage(invite.first_line.replace("INVITE", "ACK", 1))
        a.add("Via", invite.get("Via")).add("From", invite.get("From")).add("To", resp.get("To"))
        a.add("Call-ID", invite.get("Call-ID")).add("CSeq", "1 ACK")
        self.transport.sendto(a.to_bytes(), self.ua_addr)

    async def expect(self, pred, timeout=3):
        async def _wait():
            while True:
                m = await self.inbox.get()
                if pred(m):
                    return m
        return await asyncio.wait_for(_wait(), timeout)


class EndToEndTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        loop = asyncio.get_running_loop()
        self.reg = FakeRegistrar()
        transport, _ = await loop.create_datagram_endpoint(lambda: self.reg, local_addr=("127.0.0.1", 0))
        port = transport.get_extra_info("sockname")[1]
        self.store = CallStore(":memory:")
        self.acc = Account(label="Festnetz", user=USER, password=PASSWORD, domain=DOMAIN,
                           auth_user=AUTH_USER, registrar=f"127.0.0.1:{port}", expires=120)
        self.ua = SipUserAgent([self.acc], self.store, local_port=0, local_ip="127.0.0.1")
        await self.ua.start()
        await asyncio.wait_for(self.reg.registered.wait(), 5)
        for _ in range(50):  # warten bis der Status gesetzt ist
            if self.acc.status == "registered":
                break
            await asyncio.sleep(0.02)

    async def asyncTearDown(self):
        await self.ua.stop()
        self.reg.transport.close()

    async def test_register_and_calls(self):
        self.assertTrue(self.reg.auth_ok)
        self.assertEqual(self.acc.status, "registered")

        # 1) Anruf wird woanders angenommen
        inv = self.reg.invite("call-1", '"Oma" <sip:+4930999@tel.t-online.de;user=phone>;tag=f1')
        ringing = await self.reg.expect(lambda m: m.status == 180)
        self.assertIn("tag=", ringing.get("to"))
        rows = self.store.query()
        self.assertEqual(rows[0]["status"], "ringing")
        self.assertEqual(rows[0]["caller_number"], "030999")
        self.assertEqual(rows[0]["called_number"], USER)
        self.reg.cancel(inv, 'SIP;cause=200;text="Call completed elsewhere"')
        await self.reg.expect(lambda m: m.status == 200 and "CANCEL" in m.get("cseq"))
        final = await self.reg.expect(lambda m: m.status == 487)
        self.reg.ack(inv, final)
        self.assertEqual(self.store.query()[0]["status"], "answered_elsewhere")

        # 2) Anrufer legt auf -> verpasst
        inv2 = self.reg.invite("call-2", "<sip:anonymous@anonymous.invalid>;tag=f2")
        await self.reg.expect(lambda m: m.status == 180 and m.get("call-id") == "call-2")
        self.reg.invite("call-2", "<sip:anonymous@anonymous.invalid>;tag=f2")  # Retransmission
        await self.reg.expect(lambda m: m.status == 180 and m.get("call-id") == "call-2")
        self.reg.cancel(inv2)
        await self.reg.expect(lambda m: m.status == 487 and m.get("call-id") == "call-2")
        rows = self.store.query()
        self.assertEqual(len(rows), 2, "Retransmission darf keinen zweiten Eintrag erzeugen")
        latest = [r for r in rows if r["call_id"] == "call-2"][0]
        self.assertEqual((latest["status"], latest["caller_number"]), ("missed", None))

        # 3) INVITE an fremde Nummer -> 404, kein Eintrag
        m = SipMessage(f"INVITE sip:0301111@127.0.0.1 SIP/2.0")
        m.add("Via", "SIP/2.0/UDP 127.0.0.1:1;branch=z9hG4bKscan").add("From", "<sip:100@x>;tag=1")
        m.add("To", "<sip:0301111@x>").add("Call-ID", "scan").add("CSeq", "1 INVITE")
        self.reg.transport.sendto(m.to_bytes(), self.reg.ua_addr)
        await self.reg.expect(lambda r: r.status == 404)
        self.assertEqual(len(self.store.query()), 2)

        # Portal
        app = create_app(self.store, [self.acc], WebSettings(username="admin", password="pw"))
        client = TestClient(app)
        self.assertEqual(client.get("/").status_code, 401)
        html = client.get("/", auth=("admin", "pw")).text
        self.assertIn("030999", html)
        self.assertIn("Oma", html)
        self.assertIn("Nummer unterdrückt", html)
        self.assertIn("Heute", html)
        filtered = client.get("/?q=%2B4930999", auth=("admin", "pw")).text
        self.assertIn("030999", filtered)
        self.assertNotIn("anon\">Nummer unterdrückt", filtered)
        self.assertEqual(len(client.get("/api/calls?status=missed", auth=("admin", "pw")).json()), 1)
        self.assertIn("Oma", client.get("/export.csv", auth=("admin", "pw")).text)
        self.assertEqual(client.get("/health").json()["ok"], True)


if __name__ == "__main__":
    unittest.main()
