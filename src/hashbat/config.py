"""Settings come from a TOML file, then environment variables override keys."""

from __future__ import annotations

import json
import os
import re
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .keys import KEYLESS, SERVICES, variable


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
        return os.environ.get(variable(name), "").strip() or self.keys.get(name, "")

    def origin(self, name: str) -> str:
        """Where a key comes from: "environment", "config file" or nowhere."""
        if os.environ.get(variable(name), "").strip():
            return "environment"
        return "config file" if self.keys.get(name) else ""

    @property
    def fresh(self) -> bool:
        """Nothing has been set up yet: no config file, and no key in the environment."""
        return self.path is None and not any(self.key(name) for name in SERVICES)

    def secrets(self) -> list[str]:
        """Everything that must never be shown."""
        own = [str(server.get("key") or "") for server in (*self.misp, *self.cape, *self.hashlookup)]
        keys = [*self.keys.values(), *(self.key(name) for name in SERVICES)]
        return list(dict.fromkeys(filter(None, [*keys, *own, self.webhook])))

    @property
    def keyless(self) -> bool:
        """Whether no API key is set at all, neither in the file nor in the environment."""
        servers = [*self.misp, *self.cape, *self.hashlookup]
        if any(self.keys.values()) or any(server.get("key") for server in servers):
            return False
        return not any(re.fullmatch(r"HASHBAT_\w+_KEY", k) and v.strip() for k, v in os.environ.items())


def locate(explicit: str | Path | None = None) -> Path:
    """The config file in use, or the one to create if there is none."""
    if explicit:
        return Path(explicit).expanduser()
    default = config_dir() / "config.toml"
    return next((p for p in (Path("hashbat.toml"), default) if p.is_file()), default)


def _pace(raw: dict[str, Any]) -> dict[str, float]:
    """Seconds between requests. VirusTotal's is written as requests per minute, the way its plans are."""
    pace = {k: float(v) for k, v in raw.get("pace", {}).items()}
    per_minute = raw.get("virustotal", {}).get("vt_requests_per_minute")
    if per_minute is not None:
        if isinstance(per_minute, bool) or not float(per_minute) > 0:
            raise ValueError("vt_requests_per_minute must be a number above 0")
        pace["virustotal"] = 60 / float(per_minute)
    return pace


def load(explicit: str | Path | None = None) -> Config:
    path = locate(explicit)
    if not path.is_file():
        if explicit:
            raise ConfigError(f"no config file at {path}. Create it with 'hashbat init -c {path}'")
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
            pace=_pace(raw),
            proxy=general.get("proxy", ""),
            ca_bundle=general.get("ca_bundle", ""),
            timeout=float(general.get("timeout", 20)),
            hit_days=float(cache.get("hit_days", 7)),
            miss_days=float(cache.get("miss_days", 1)),
        )
    except (AttributeError, TypeError, ValueError) as exc:
        raise ConfigError(f"{path}: a setting has the wrong type ({exc})") from None
    return config


def _entry(name: str) -> str:
    service = SERVICES[name]
    return (
        f"# {service.title}: {service.adds}\n#   Sign up: {service.signup}\n"
        f'#   Free: {service.free}. Limit: {service.limit}.\n{name} = ""\n'
    )


_ENTRIES = "\n".join(map(_entry, SERVICES))
_OTHERS = "\n".join(f"#   {name:<12} {title}, {adds}: {url}" for name, (title, url, adds) in KEYLESS.items())
TEMPLATE = f"""\
# hashbat configuration
#
# Every key is optional, and hashbat runs without any. Let 'hashbat init' fill this in, or
# copy this file to ~/.config/hashbat/config.toml and edit it. Keep the real one out of git.
# A key can also come from the environment, which wins: HASHBAT_VIRUSTOTAL_KEY, HASHBAT_OTX_KEY, ...

[general]
timeout = 20          # seconds per request
proxy = ""            # e.g. "http://127.0.0.1:8080"; blank uses HTTPS_PROXY if set
ca_bundle = ""        # PEM file, if your network intercepts TLS
disabled = []         # source names to never query, e.g. ["polyswarm"]

[keys]
{_ENTRIES}
# These sources are free, need no signup and always run. There is nothing to fill in for them.
{_OTHERS}

[virustotal]
vt_requests_per_minute = 4   # the free API allows 4. Raise it if you have a premium key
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

# Minimum seconds between requests for any other source.
[pace]
# hybridanalysis = 1
"""


def _write_private(path: Path, text: str) -> None:
    """Replace a file in one step, readable only by its owner from the first byte."""
    path = path.resolve()  # follow a symlink instead of replacing it
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, partial = tempfile.mkstemp(dir=path.parent, prefix=".hashbat-")  # created with mode 0600
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        os.replace(partial, path)
    except BaseException:
        Path(partial).unlink(missing_ok=True)
        raise


def write_template(path: Path) -> None:
    """Create a config without any keys in it. Never overwrites."""
    if path.exists():
        raise FileExistsError(17, "File exists", str(path))
    _write_private(path, TEMPLATE)


def _edited(text: str, name: str, value: str) -> str:
    """Change one entry under [keys] and leave every other line, comments included, as it is."""
    lines = text.split("\n")
    quoted = json.dumps(value)
    entry = re.compile(rf"""(\s*(["']?){re.escape(name)}\2\s*=\s*)("(?:[^"\\]|\\.)*"|'[^']*')(.*)""", re.I | re.S)
    start = next((n for n, line in enumerate(lines) if re.match(r"\s*\[\s*keys\s*\]", line)), None)
    if start is None:
        return f"{text.rstrip()}\n\n[keys]\n{name} = {quoted}\n".lstrip()
    for number in range(start + 1, len(lines)):
        if re.match(r"\s*\[", lines[number]):
            break
        if found := entry.fullmatch(lines[number]):
            lines[number] = f"{found[1]}{quoted}{found[4]}"
            return "\n".join(lines)
    lines.insert(start + 1, f"{name} = {quoted}")
    return "\n".join(lines)


def store_key(path: Path, name: str, value: str) -> None:
    """Set one key in the config file, or blank it. Creates the file if needed."""

    def parsed(text: str) -> dict[str, Any]:
        raw = tomllib.loads(text)
        raw["keys"] = {k.lower(): v for k, v in raw.get("keys", {}).items()}
        return raw

    try:
        before = path.read_bytes().decode("utf-8") if path.exists() else TEMPLATE
        expected = parsed(before)
        expected["keys"][name] = value
        after = _edited(before, name, value)
    except (tomllib.TOMLDecodeError, UnicodeDecodeError, AttributeError) as exc:
        raise ConfigError(f"cannot edit {path}: {exc}") from None
    try:  # an unusual layout could fool a line editor, so prove that only this entry changed
        safe = parsed(after) == expected
    except tomllib.TOMLDecodeError:
        safe = False
    if not safe:
        raise ConfigError(f"cannot edit {path} safely. Set {name} under [keys] by hand")
    _write_private(path, after)
