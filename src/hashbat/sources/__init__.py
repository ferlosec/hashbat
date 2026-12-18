"""Source registry. To add a service, write a Source subclass and list it here."""

from __future__ import annotations

from ..config import Config
from ..net import Client
from .abusech import MalwareBazaar, ThreatFox, UrlHaus, Yaraify
from .antivirus import MetaDefender, OpenTip, PolySwarm, VirusTotal
from .base import Source
from .community import Maltiverse, Misp, Otx, UrlScan, Valhalla
from .knownfiles import Bootloaders, Cymru, Hashlookup, LolDrivers, OwnHashlookup
from .repositories import MalShare, Mwdb, VirusShare
from .sandboxes import Cape, FileScan, HybridAnalysis, Intezer, JoeSandbox, Triage

FILE_SOURCES: tuple[type[Source], ...] = (
    VirusTotal, OpenTip, MetaDefender, PolySwarm,
    MalwareBazaar, ThreatFox, UrlHaus, Yaraify,
    HybridAnalysis, Triage, JoeSandbox, FileScan, Intezer,
    Otx, Maltiverse, Valhalla, UrlScan,
    MalShare, VirusShare, Mwdb,
    Cymru, Hashlookup, LolDrivers, Bootloaders,
)  # fmt: skip


def build(config: Config, client: Client) -> list[Source]:
    """Every file source, with or without a key, minus the disabled ones."""
    sources: list[Source] = [cls(config, client) for cls in FILE_SOURCES]
    sources += [Misp(config, client, instance) for instance in config.misp]
    sources += [Cape(config, client, instance) for instance in config.cape]
    sources += [OwnHashlookup(config, client, instance) for instance in config.hashlookup]
    return [s for s in sources if s.name not in config.disabled]


__all__ = ["FILE_SOURCES", "Misp", "Source", "build"]
