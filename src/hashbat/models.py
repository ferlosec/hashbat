"""Plain data shared by every layer.

An *echo* is one source's answer about one hash. A *Finding* is everything
hashbat concluded about that hash once all the echoes are in.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
from typing import Any

# Echo states
HIT = "hit"  # the source knows the file
MISS = "miss"  # the source answered: never seen it
ERROR = "error"  # the source did not give a usable answer
SKIPPED = "skipped"  # we never asked (no key, or no usable hash type)

# How another indicator relates to this one, strongest first
LINKS = ("c2", "delivery", "resolves", "hosts", "contacted", "served", "embedded", "sample")

# Finding ratings, worst first
RATINGS = ("malicious", "suspicious", "inconclusive", "unknown", "clean")

# Pseudo-source for what we read from a file ourselves
LOCAL = "local"
# These describe any file or host at all, so an answer from them does not make it "known"
CONTEXT = frozenset({LOCAL, "dns", "asn", "rdap", "tor"})

# Echo stances: which way a hit leans
MALICIOUS = "malicious"
SUSPICIOUS = "suspicious"
BENIGN = "benign"
NEUTRAL = "neutral"


@dataclass
class Echo:
    source: str
    state: str = MISS
    stance: str = NEUTRAL
    confidence: float = 0.0  # 0..1, how sure this source is of its stance
    headline: str = ""  # one line for a human
    link: str = ""
    detections: tuple[int, int] | None = None
    families: dict[str, float] = field(default_factory=dict)  # name -> 0..1 strength
    labels: list[str] = field(default_factory=list)  # raw AV names, mined for families
    tags: list[str] = field(default_factory=list)
    names: list[str] = field(default_factory=list)
    hashes: dict[str, str] = field(default_factory=dict)
    facts: dict[str, Any] = field(default_factory=dict)  # file_type, size, imphash, signer...
    techniques: dict[str, str] = field(default_factory=dict)  # T1059 -> name
    actors: list[str] = field(default_factory=list)
    yara: list[str] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)  # what the source found in the file, strongest first
    network: list[dict[str, str]] = field(default_factory=list)  # {kind, value}, see LINKS
    reports: list[dict[str, str]] = field(default_factory=list)  # {title, link, date}
    cves: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    engines: dict[str, str] = field(default_factory=dict)  # AV vendor -> what it calls the file
    # {title, link, date, indicators, families, techniques, adversary, cves}, see campaigns
    pulses: list[dict[str, Any]] = field(default_factory=list)
    evidence: str = ""  # the headline in a few words, where it can be shorter
    advice: str = ""  # for an error: what went wrong and what to do about it
    first_seen: str = ""
    last_seen: str = ""
    cached: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Echo:
        known = {f.name for f in fields(cls)}
        data = {k: v for k, v in raw.items() if k in known}
        if data.get("detections"):
            data["detections"] = tuple(data["detections"])
        return cls(**data)


@dataclass
class Reason:
    source: str
    stance: str
    points: int  # signed share of the score
    text: str


@dataclass
class Family:
    name: str
    votes: float
    sources: list[str]
    aliases: list[str] = field(default_factory=list)
    description: str = ""
    actors: list[str] = field(default_factory=list)
    link: str = ""
    conflicting: bool = False  # lost the vote, but not by enough to leave it out
    kind: str = "family"  # family | tool | technique | unknown, see families.KINDS
    members: list[str] = field(default_factory=list)  # names merged into this one, such as Meterpreter
    mentions: dict[str, int] = field(default_factory=dict)  # source -> how many times it named this
    weak: bool = False  # only pulses name it, so it is campaign context, not evidence about the file


@dataclass
class Finding:
    query: str
    kind: str = "file"  # file | ip | domain | url
    comment: str = ""
    hashes: dict[str, str] = field(default_factory=dict)
    rating: str = "unknown"  # malicious | suspicious | clean | inconclusive | unknown
    score: int = 0
    summary: str = ""
    flags: list[str] = field(default_factory=list)
    reasons: list[Reason] = field(default_factory=list)
    families: list[Family] = field(default_factory=list)  # malware families and tools only
    others: list[Family] = field(default_factory=list)  # techniques, campaigns and names nobody can place
    leads: list[str] = field(default_factory=list)  # hashbat commands to run next, then advice in words
    context: list[str] = field(default_factory=list)  # background for the analyst, not a task
    detections: dict[str, tuple[int, int]] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)
    names: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)  # download locations that sources list among the names
    facts: dict[str, Any] = field(default_factory=dict)
    techniques: dict[str, str] = field(default_factory=dict)
    actors: list[str] = field(default_factory=list)  # named by a source, see attribution for the rest
    attribution: list[dict[str, str]] = field(default_factory=list)  # {actor, basis}
    labels: list[str] = field(default_factory=list)  # raw AV names, those naming the family first
    yara: list[str] = field(default_factory=list)
    network: list[dict[str, str]] = field(default_factory=list)
    reports: list[dict[str, str]] = field(default_factory=list)  # {title, link, date, source}
    cves: list[dict[str, Any]] = field(default_factory=list)  # {id, exploited, ransomware, name, epss, origin}
    engines: dict[str, str] = field(default_factory=dict)
    ignored: dict[str, str] = field(default_factory=dict)  # pulse link -> why it was not used
    change: str = ""  # what moved since this was last checked
    first_seen: str = ""
    last_seen: str = ""
    echoes: list[Echo] = field(default_factory=list)
    origins: dict[str, dict[str, list[str]]] = field(default_factory=dict)  # field -> value -> sources
    pivots: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
