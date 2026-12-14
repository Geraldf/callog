"""Startpunkt: python -m calllog --config /etc/calllog/config.toml"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys

import uvicorn

from .config import load_config
from .db import CallStore
from .sip import SipUserAgent
from .web import create_app

log = logging.getLogger("calllog")


async def run(config_path: str) -> None:
    cfg = load_config(config_path)
    logging.getLogger().setLevel(cfg.log_level.upper())
    store = CallStore(cfg.database)
    stale = store.mark_stale()
    if stale:
        log.info("%s offene Anrufe aus vorherigem Lauf als 'unbekannt' markiert", stale)
    if not cfg.accounts:
        log.warning("Keine [[accounts]] konfiguriert – es wird nur das Web-Portal gestartet")

    s = cfg.sip
    ua = SipUserAgent(cfg.accounts, store, local_port=s.local_port, local_ip=s.local_ip,
                      user_agent=s.user_agent, nat_contact=s.nat_contact,
                      keepalive_interval=s.keepalive_interval, max_ring_seconds=s.max_ring_seconds,
                      allowed_networks=s.allowed_networks, country_code=s.country_code)
    await ua.start()

    app = create_app(store, cfg.accounts, cfg.web)
    server = uvicorn.Server(uvicorn.Config(app, host=cfg.web.host, port=cfg.web.port,
                                           log_level="warning", access_log=False))
    log.info("Web-Portal auf http://%s:%s", cfg.web.host, cfg.web.port)
    try:
        await server.serve()
    finally:
        log.info("Beende …")
        await ua.stop()
        store.close()


def main() -> None:
    p = argparse.ArgumentParser(prog="calllog", description="SIP-Anrufprotokoll mit Web-Portal")
    p.add_argument("-c", "--config", default=os.environ.get("CALLLOG_CONFIG", "/etc/calllog/config.toml"))
    args = p.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
                        stream=sys.stdout)
    try:
        asyncio.run(run(args.config))
    except FileNotFoundError as e:
        sys.exit(f"Konfiguration nicht gefunden: {e.filename}")
    except ValueError as e:
        sys.exit(f"Konfigurationsfehler: {e}")


if __name__ == "__main__":
    main()
