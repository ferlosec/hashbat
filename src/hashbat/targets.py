"""Finding file hashes in messy text, and telling the kind of a network indicator a source reports."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from functools import cache
from importlib.resources import files
from typing import Any
from urllib.parse import urlsplit

KINDS = {32: "md5", 40: "sha1", 64: "sha256"}
HOST_KINDS = ("ip", "domain", "url")

# Longest first, and never inside a longer hex run (a SHA-512 is not a SHA-256).
_HASH = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])")
_URL = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>(){}|\\^`]+", re.I)
_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"(?<![\w@./\\-])(?:{_LABEL}\.)+(?:[a-z]{{2,24}}|xn--[a-z0-9-]{{2,59}})(?![\w\\-]|\.\w)", re.I)
_REFANG = (
    (re.compile(r"\bh(?:xx|\*\*|tt)p(s?)(?=\W)", re.I), r"http\1"),
    (re.compile(r"\[(?:\.|dot)\]|\((?:\.|dot)\)|\{(?:\.|dot)\}", re.I), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[://\]"), "://"),
)
_EDGES = "-* \t\r\n,;:|\"'`<>()[]{}="

_EXAMPLE_DOMAINS = ("example.com", "example.net", "example.org")

# Hashes that identify nothing. Looking them up wastes quota and returns noise.
HOLLOW = {
    hashlib.new(kind, data).hexdigest(): label
    for kind in KINDS.values()
    for data, label in ((b"", "hash of an empty file"), (b"\n", "hash of a lone newline"))
}


@dataclass(frozen=True)
class Target:
    value: str
    comment: str = ""
    # Filled in when the target is a local file we could read ourselves.
    hashes: dict[str, str] = field(default_factory=dict, compare=False)
    facts: dict[str, Any] = field(default_factory=dict, compare=False)
    traits: list[str] = field(default_factory=list, compare=False)

    @property
    def kind(self) -> str:
        return classify(self.value) or "unknown"

    @property
    def is_host(self) -> bool:
        return self.kind in HOST_KINDS

    @property
    def hollow(self) -> str:
        """Why looking this up is pointless, or an empty string if it is not."""
        kind = self.kind
        if kind == "ip":
            return "" if ipaddress.ip_address(self.value).is_global else "private or reserved address"
        if kind in ("domain", "url"):
            host = host_of(self.value)
            if classify(host) == "ip":
                return Target(host).hollow
            return "reserved example domain" if host.endswith(_EXAMPLE_DOMAINS) else ""
        if len(set(self.value)) == 1:
            return "placeholder value, not a real hash"
        return HOLLOW.get(self.value, "")


@cache
def _tlds() -> frozenset[str]:
    text = files("hashbat").joinpath("data", "tlds.txt").read_text(encoding="ascii")
    return frozenset(line for line in text.split() if not line.startswith("#"))


def host_of(value: str) -> str:
    """The host part of a URL, or the value itself."""
    if "://" not in value:
        return value
    try:
        return (urlsplit(value).hostname or "").rstrip(".")
    except ValueError:
        return ""


@cache
def classify(value: str) -> str | None:
    """md5, sha1, sha256, ip, domain or url for a string that is exactly one indicator."""
    if _HASH.fullmatch(value):
        return KINDS[len(value)]
    if _URL.fullmatch(value):
        return "url" if host_of(value) else None
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass
    if len(value) <= 253 and _DOMAIN.fullmatch(value) and value.rsplit(".", 1)[-1].lower() in _tlds():
        return "domain"
    return None


def refang(text: str) -> str:
    """Undo the usual ways of making an indicator unclickable."""
    for pattern, plain in _REFANG:
        text = pattern.sub(plain, text)
    return text


def _comment(line: str, found: Iterable[str]) -> str:
    """The rest of the line, with an ellipsis where an indicator stood in running text."""
    for value in found:
        line = line.replace(value, " … ")
    line = re.sub(r"(?<=[,;|])[\s…]*(?=[,;|])", "", re.sub(r"\s+", " ", line))
    line = re.sub(r"(?:\s*[,;|]\s*)+", ", ", line)
    return re.sub(r" ?… ?(?=[).,])", "…", line).replace("( ", "(").strip(_EDGES + "…")[:200]


def complaint(text: str) -> str:
    """Say why something typed in cannot be checked, so a mistyped hash is easy to spot."""
    word = text.strip().lower()
    if len(word) >= 8 and word.isalnum() and word.isascii():
        odd = sorted(set(word) - set("0123456789abcdef"))
        if not odd:
            return f"that has {len(word)} characters. A SHA-256 has 64, a SHA-1 has 40 and an MD5 has 32."
        if len(word) in (32, 40, 64):
            return f"that is not a hash: it contains {', '.join(odd[:5])}. Hashes use only 0-9 and a-f."
    return "that is not a valid SHA-256, SHA-1 or MD5 hash."


def extract(lines: Iterable[str], *, sure: bool = False, repeats: bool = False) -> Iterator[Target]:
    """Yield each distinct file hash once, in order, with the rest of its line as comment.

    `sure` says the text is meant to be hashes, as when typed on the command line.
    """
    seen: set[str] = set()
    for original in lines:
        line = refang(original)
        found: list[tuple[str, str]] = []
        found += [(m, m.lower()) for m in _HASH.findall(line)]
        if not found:
            continue
        comment = _comment(line, sorted({raw for raw, _ in found}, key=len, reverse=True))
        for _, value in found:
            target = Target(value, comment)
            if value in seen and not repeats:
                continue
            seen.add(value)
            yield target
