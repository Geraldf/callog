"""Konfiguration aus einer TOML-Datei laden."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .sip import Account


@dataclass
class SipSettings:
    local_port: int = 5070
    local_ip: str | None = None
    user_agent: str = "SIP-CallLog/1.0"
    nat_contact: bool = True
    keepalive_interval: float = 20.0
    max_ring_seconds: float = 300.0
    allowed_networks: list[str] = field(default_factory=list)
    country_code: str = "49"


@dataclass
class WebSettings:
    host: str = "0.0.0.0"
    port: int = 8080
    username: str | None = None
    password: str | None = None
    timezone: str = "Europe/Berlin"
    title: str = "Anrufliste"


@dataclass
class Config:
    sip: SipSettings
    web: WebSettings
    accounts: list[Account]
    database: str = "/var/lib/calllog/calls.db"
    log_level: str = "INFO"


def _pick(cls, data: dict):
    known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
    unknown = set(data) - set(known)
    if unknown:
        raise ValueError(f"Unbekannte Einstellung(en) in [{cls.__name__}]: {', '.join(sorted(unknown))}")
    return cls(**known)


def load_config(path: str | os.PathLike) -> Config:
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    accounts = []
    for i, a in enumerate(data.get("accounts", []), 1):
        missing = [k for k in ("user", "password", "domain") if not a.get(k)]
        if missing:
            raise ValueError(f"Account #{i}: fehlende Felder {', '.join(missing)}")
        allowed = {"label", "user", "password", "domain", "auth_user", "registrar", "number", "expires"}
        bad = set(a) - allowed
        if bad:
            raise ValueError(f"Account #{i}: unbekannte Felder {', '.join(sorted(bad))}")
        accounts.append(Account(
            label=a.get("label") or a.get("number") or a["user"],
            user=str(a["user"]),
            password=str(a["password"]),
            domain=a["domain"],
            auth_user=a.get("auth_user") or None,
            registrar=a.get("registrar") or None,
            number=str(a["number"]) if a.get("number") else None,
            expires=int(a.get("expires", 600)),
        ))
    return Config(
        sip=_pick(SipSettings, data.get("sip", {})),
        web=_pick(WebSettings, data.get("web", {})),
        accounts=accounts,
        database=data.get("database", {}).get("path", "/var/lib/calllog/calls.db"),
        log_level=data.get("logging", {}).get("level", "INFO"),
    )
