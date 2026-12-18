"""The contract every source follows, plus small parsing helpers."""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, ClassVar

from .. import keys
from ..config import Config, cache_dir
from ..models import BENIGN, HIT, MALICIOUS, NEUTRAL, SUSPICIOUS, Echo
from ..net import Client, NotFound, Pacer, QuotaReached, SourceError

log = logging.getLogger("hashbat")

NO_KEY = "needs key"
BAD_KEY = "invalid key"
KEY_REJECTED = "key rejected"
TEST_FILE = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"  # WannaCry, known nearly everywhere
TEST_HASHES = {
    "sha256": TEST_FILE,
    "sha1": "5ff465afaabcbf0150d1a3ab2c2e74f3a4426467",
    "md5": "84c82835a5d21bbcf75a61706d8ab549",
}

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)


class Source:
    """One intelligence service.

    Subclasses set the class attributes and implement `lookup`, which returns
    an Echo for a known file or raises NotFound / SourceError.
    """

    name: ClassVar[str]
    title: ClassVar[str]
    about: ClassVar[str]
    key_name: ClassVar[str] = ""  # entry under [keys]; empty when no key is used
    key_required: ClassVar[bool] = True
    accepts: ClassVar[tuple[str, ...]] = ("sha256", "sha1", "md5")  # in order of preference
    pace: ClassVar[float] = 0.0
    weight: ClassVar[float] = 0.5  # how far to trust a fully confident answer, 0..1
    lineage: ClassVar[str] = ""  # sources that share upstream data share a lineage

    def __init__(self, config: Config, client: Client) -> None:
        self.config = config
        self.client = client
        self.key = config.key(self.key_name) if self.key_name else ""
        self.pacer = Pacer(config.pace.get(self.name, self.pace))
        self.resting = ""  # why we stopped asking, once told to back off
        self.trouble = ""  # what is wrong with the key, which puts the source out of use
        self.patient = False  # wait for more quota instead of giving up
        self.notify: Callable[[str], None] = log.info
        if self.key and keys.check(self.key_name, self.key):
            self.key, self.trouble = "", BAD_KEY

    @property
    def ready(self) -> bool:
        if self.trouble:
            return False
        return bool(self.key) or not (self.key_name and self.key_required)

    def pick(self, hashes: dict[str, str]) -> tuple[str, str] | None:
        """The best hash we hold that this source understands, as (kind, value)."""
        return next(((kind, hashes[kind]) for kind in self.accepts if kind in hashes), None)

    def lookup(self, kind: str, value: str) -> Echo:
        raise NotImplementedError

    def advise(self, problem: str) -> str:
        """The problem in a few words, with what the user can do about it."""
        free = self.key_name and not self.key  # it works without a key, so the key is the free kind
        add_key = "add a free key with 'hashbat init'"
        for sign, short, remedy in (
            ("rejected", "API key rejected", f"check {self.key_name} under [keys], then run 'hashbat sources --test'"),
            ("denied", "access denied", add_key if free else "check what your key's plan covers"),
            ("quota", "rate limit", add_key if free else "try again later or use --wait-quota"),
            ("timed out", "timed out", "run it again or raise 'timeout' in the config"),
            ("TLS", "TLS certificate problem", "set 'ca_bundle' in the config if your network intercepts TLS"),
            ("proxy", "proxy refused the connection", "check 'proxy' in the config"),
            ("connection failed", "connection failed", "check your network, then run it again"),
            ("HTTP 5", problem, "the service is having trouble, try again later"),
        ):
            if sign in problem:
                return f"{short}, {remedy}"
        return problem

    def echo(self, **kwargs: Any) -> Echo:
        return Echo(source=self.name, state=HIT, **kwargs)

    def probe(self) -> None:
        """One call that proves the key works. Raises KeyRejected if it does not."""
        kind = self.accepts[0]
        self.lookup(kind, TEST_HASHES[kind])

    def get(self, url: str, **kwargs: Any) -> Any:
        return self.call("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> Any:
        return self.call("POST", url, **kwargs)

    def call(self, method: str, url: str, *, paced: bool = True, **kwargs: Any) -> Any:
        while True:
            try:
                reply = self.client.json(method, url, pacer=self.pacer if paced else None, **kwargs)
            except QuotaReached as exc:
                if not self.patient:
                    raise
                self.back_off(exc)
                paced = True  # the pacer does the waiting
            else:
                self.pacer.relax()
                return reply

    def back_off(self, exc: QuotaReached) -> None:
        """Hold every call to this source until there may be quota again."""
        if pause := self.pacer.hold(exc.retry_after):
            self.notify(f"{self.title}: {exc}. Waiting {pause:.0f} s, then trying again.")


class Dataset:
    """A public file fetched once, kept on disk, and refreshed when stale."""

    def __init__(self, name: str, url: str, days: float = 7, *, text: bool = False) -> None:
        self.path: Path = cache_dir() / f"{name}.json"
        self.url = url
        self.days = days
        self.text = text  # the body is plain text, not JSON
        self._lock = threading.Lock()
        self._data: Any = None

    def load(self, client: Client, reduce: Any) -> Any:
        """Return the reduced dataset. A stale copy beats none when the host is down."""
        with self._lock:
            if self._data is not None:
                return self._data
            fresh = self.path.exists() and time.time() - self.path.stat().st_mtime < self.days * 86400
            if fresh and (stored := self._read()) is not None:
                self._data = stored
                return stored
            try:
                patience = max(60, client.timeout)
                if self.text:
                    reply = client.request("GET", self.url, timeout=patience).text
                else:
                    reply = client.json("GET", self.url, timeout=patience)
                self._data = reduce(reply)
            except (SourceError, NotFound, AttributeError, KeyError, TypeError, ValueError) as exc:
                self._data = self._read()
                if self._data is None:
                    raise SourceError(f"dataset unavailable ({exc})") from None
                return self._data
            self.path.parent.mkdir(parents=True, exist_ok=True)
            partial = self.path.with_suffix(".part")
            partial.write_text(json.dumps(self._data), encoding="utf-8")
            partial.replace(self.path)
            return self._data

    def _read(self) -> Any:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None


def uniq(items: Any, limit: int = 50) -> list[str]:
    """Distinct non-empty strings, ignoring case, in order."""
    seen: dict[str, str] = {}
    for item in items or []:
        text = str(item).strip() if item is not None else ""
        if text:
            seen.setdefault(text.lower(), text)
    return list(seen.values())[:limit]


def digests(raw: dict[str, Any], **names: str) -> dict[str, str]:
    """Pull md5/sha1/sha256 out of a reply, given the key each one lives under."""
    out = {}
    for kind, length in (("md5", 32), ("sha1", 40), ("sha256", 64)):
        value = str(raw.get(names.get(kind, kind)) or "").lower()
        if re.fullmatch(rf"[0-9a-f]{{{length}}}", value):
            out[kind] = value
    return out


def facts(**values: Any) -> dict[str, Any]:
    return {k: v for k, v in values.items() if v not in (None, "", 0, [], {})}


def cves(*texts: Any) -> list[str]:
    return uniq(m.upper() for text in texts for m in _CVE.findall(str(text or "")))


def engines(bad: int, total: int) -> tuple[str, float]:
    """Turn an antivirus tally into a stance and confidence.

    One or two detections out of dozens is usually a false positive, so the
    curve is deliberately flat at the bottom.
    """
    if total <= 0:
        return NEUTRAL, 0.0
    if bad == 0:
        return (BENIGN, 0.55) if total >= 20 else (BENIGN, 0.3)
    ratio = bad / total
    if bad <= 2 and total >= 20:
        return SUSPICIOUS, 0.35
    if bad <= 5 and total >= 20:
        return SUSPICIOUS, 0.75
    return MALICIOUS, min(1.0, 0.65 + ratio * 0.6)


def instance_name(kind: str, instance: dict[str, Any]) -> str:
    """Name for a self-hosted server: misp-work for [[misp]] name = "work"."""
    label = re.sub(r"[^a-z0-9-]", "", str(instance.get("name", "")).lower())
    return f"{kind}-{label or 'own'}" if label or kind == "hashlookup" else kind
