"""Finding indicators in messy text: file hashes, IP addresses, domains and URLs."""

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
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
_IPV6 = re.compile(r"(?<![\w:.])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?![\w:.])", re.I)
_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"(?<![\w@./\\-])(?:{_LABEL}\.)+(?:[a-z]{{2,24}}|xn--[a-z0-9-]{{2,59}})(?![\w\\-]|\.\w)", re.I)
_REFANG = (
    (re.compile(r"\bh(?:xx|\*\*|tt)p(s?)(?=\W)", re.I), r"http\1"),
    (re.compile(r"\[(?:\.|dot)\]|\((?:\.|dot)\)|\{(?:\.|dot)\}", re.I), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[://\]"), "://"),
)
_EDGES = "-* \t\r\n,;:|\"'`<>()[]{}="

# Real top-level domains that are far more often file extensions in logs and reports.
_LOOKS_LIKE_FILE = {"zip", "mov", "sh", "py", "pl", "rs", "md", "so", "ps", "pub", "app", "cab", "cc", "bat"}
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
def registered_domain(host: str) -> str:
    """A good guess at the name someone registered, without a full public-suffix list."""
    labels = host.split(".")
    second_level = {"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob", "nom"}
    keep = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in second_level else 2
    return ".".join(labels[-keep:])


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


def _hosts(line: str, original: str, *, sure: bool) -> Iterator[tuple[str, str]]:
    """(text as written, normalised value) for each host or URL in a refanged line."""
    for match in _URL.finditer(line):
        url = match.group().rstrip(".,;:!?]")
        host = host_of(url).lower()
        if classify(host) not in ("ip", "domain"):
            continue
        bare = urlsplit(url).path in ("", "/") and not urlsplit(url).query
        yield url, host if bare and not sure else url  # checking a URL asks about its host as well
    rest = _URL.sub(" ", line)
    for pattern in (_IPV4, _IPV6):
        for match in pattern.finditer(rest):
            try:
                yield match.group(), str(ipaddress.ip_address(match.group()))
            except ValueError:
                continue
    for match in _DOMAIN.finditer(rest):
        name = match.group().lower()
        if classify(name) != "domain":
            continue
        # backup.zip is a file unless someone took the trouble to write backup[.]zip
        if sure or name.rsplit(".", 1)[-1] not in _LOOKS_LIKE_FILE or name not in original.lower():
            yield match.group(), name


def complaint(text: str, *, hosts: bool = False) -> str:
    """Say why something typed in cannot be checked, so a mistyped hash is easy to spot."""
    word = text.strip().lower()
    if hosts:
        if _HASH.search(word):
            return "that is a hash. Check it with 'hashbat <hash>'."
        return "that is not a public IP address, domain or URL."
    if len(word) >= 8 and word.isalnum() and word.isascii():
        odd = sorted(set(word) - set("0123456789abcdef"))
        if not odd:
            return f"that has {len(word)} characters. A SHA-256 has 64, a SHA-1 has 40 and an MD5 has 32."
        if len(word) in (32, 40, 64):
            return f"that is not a hash: it contains {', '.join(odd[:5])}. Hashes use only 0-9 and a-f."
    return "that is not a valid SHA-256, SHA-1 or MD5 hash."


def extract(
    lines: Iterable[str], *, hosts: bool = False, sure: bool = False, repeats: bool = False
) -> Iterator[Target]:
    """Yield each distinct indicator once, in order, with the rest of its line as comment.

    `sure` says the text is meant to be indicators, as when typed on the command
    line. Otherwise private addresses and names like `setup.py` are passed over.
    """
    seen: set[str] = set()
    for original in lines:
        line = refang(original)
        found: list[tuple[str, str]] = []
        found += [(m, m.lower()) for m in _HASH.findall(line)]
        if hosts:
            found += list(_hosts(line, original, sure=sure))
        if not found:
            continue
        comment = _comment(line, sorted({raw for raw, _ in found}, key=len, reverse=True))
        for _, value in found:
            target = Target(value, comment)
            if (value in seen and not repeats) or (hosts and not sure and target.is_host and target.hollow):
                continue
            seen.add(value)
            yield target
