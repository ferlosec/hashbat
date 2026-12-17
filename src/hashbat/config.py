"""Settings come from a TOML file, then environment variables override keys."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class ConfigError(Exception):
    pass


def config_dir() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "hashbat"


def cache_dir() -> Path:
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "hashbat"


@dataclass
class Config:
    path: Path | None = None
    keys: dict[str, str] = field(default_factory=dict)
    misp: list[dict[str, Any]] = field(default_factory=list)
    cape: list[dict[str, Any]] = field(default_factory=list)
    hashlookup: list[dict[str, Any]] = field(default_factory=list)
    vendors: list[str] = field(default_factory=list)
    deep: bool = False
    webhook: str = ""
    disabled: list[str] = field(default_factory=list)
    pace: dict[str, float] = field(default_factory=dict)
    proxy: str = ""
    ca_bundle: str = ""
    timeout: float = 20
    hit_days: float = 7
    miss_days: float = 1

    def key(self, name: str) -> str:
        return os.environ.get(f"HASHBAT_{name.upper()}_KEY", "").strip() or self.keys.get(name, "")


def load(explicit: str | None = None) -> Config:
    if explicit:
        path: Path | None = Path(explicit).expanduser()
        if not path.is_file():
            raise ConfigError(f"no config file at {path}")
    else:
        candidates = (Path("hashbat.toml"), config_dir() / "config.toml")
        path = next((p for p in candidates if p.is_file()), None)
    if not path:
        return Config()
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from None
    try:
        general, cache = raw.get("general", {}), raw.get("cache", {})
        config = Config(
            path=path,
            keys={k.lower(): str(v).strip() for k, v in raw.get("keys", {}).items() if str(v).strip()},
            misp=[m for m in raw.get("misp", []) if m.get("url") and m.get("key")],
            cape=[m for m in raw.get("cape", []) if m.get("url")],
            hashlookup=[m for m in raw.get("hashlookup", []) if m.get("url")],
            vendors=[str(v) for v in raw.get("virustotal", {}).get("vendors", [])],
            deep=bool(raw.get("virustotal", {}).get("deep", False)),
            webhook=str(raw.get("watch", {}).get("webhook", "")),
            disabled=list(general.get("disabled", [])),
            pace={k: float(v) for k, v in raw.get("pace", {}).items()},
            proxy=general.get("proxy", ""),
            ca_bundle=general.get("ca_bundle", ""),
            timeout=float(general.get("timeout", 20)),
            hit_days=float(cache.get("hit_days", 7)),
            miss_days=float(cache.get("miss_days", 1)),
        )
    except (AttributeError, TypeError, ValueError) as exc:
        raise ConfigError(f"{path}: a setting has the wrong type ({exc})") from None
    return config


TEMPLATE = """\
# hashbat configuration
#
# Every key is optional. Sources without a key are skipped, and several need none.
# A key can also come from the environment: HASHBAT_VIRUSTOTAL_KEY, HASHBAT_OTX_KEY, ...

[general]
timeout = 20          # seconds per request
proxy = ""            # e.g. "http://127.0.0.1:8080"; blank uses HTTPS_PROXY if set
ca_bundle = ""        # PEM file, if your network intercepts TLS
disabled = []         # source names to never query, e.g. ["polyswarm"]

[keys]
# Free registration
virustotal = ""       # https://www.virustotal.com/gui/my-apikey
abusech = ""          # https://auth.abuse.ch  (one key: MalwareBazaar, ThreatFox, URLhaus, YARAify)
otx = ""              # https://otx.alienvault.com/settings  (optional; anonymous use is throttled)
hybridanalysis = ""   # https://hybrid-analysis.com/my-account?tab=%23api-key-tab
triage = ""           # https://tria.ge/account
opentip = ""          # https://opentip.kaspersky.com/token
metadefender = ""     # https://metadefender.com/account
polyswarm = ""        # https://polyswarm.network/account/api-keys
malshare = ""         # https://malshare.com/register.php
mwdb = ""             # https://mwdb.cert.pl  (profile > API keys)
joesandbox = ""       # https://jbxcloud.joesecurity.org  (user settings > API key)
abuseipdb = ""        # https://www.abuseipdb.com/account/api
greynoise = ""        # https://viz.greynoise.io/account  (optional; raises the limit)
urlscan = ""          # https://urlscan.io/user/profile  (optional; raises the limit)
intezer = ""          # https://analyze.intezer.com/account-details
maltiverse = ""       # https://maltiverse.com  (optional; raises the limit)

# By invitation or subscription
virusshare = ""       # https://virusshare.com
valhalla = ""         # https://valhalla.nextron-systems.com

[virustotal]
vendors = []          # engines to show by name, e.g. ["Microsoft", "Sophos"], or ["ALL"]
deep = false          # also fetch behaviour, contacted hosts and comments (5 requests per file)

[watch]
webhook = ""          # Slack, Teams, Discord or Mattermost URL that "hashbat watch" reports to

# Your own servers. Repeat a block to add more.
# [[misp]]
# name = "work"
# url = "https://misp.example.org"
# key = ""
# verify = true
#
# [[cape]]
# name = "lab"
# url = "https://cape.example.org"
# key = ""
#
# [[hashlookup]]
# name = "goldimage"
# url = "https://hashlookup.example.org"

[cache]
hit_days = 7          # how long to trust "known file" answers
miss_days = 1         # how long to trust "never seen it" answers

# Minimum seconds between requests, per source. Raise or lower to match your plan.
[pace]
virustotal = 15       # the free API allows 4 requests a minute
"""


def write_template(path: Path) -> None:
    """Create the config readable only by its owner. Never overwrites."""
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(TEMPLATE)
