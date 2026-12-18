"""Source registry. To add a service, write a Source subclass and list it here."""

from __future__ import annotations

from ..config import Config
from ..net import Client
from .abusech import MalwareBazaar, ThreatFox, UrlHaus, Yaraify
from .antivirus import MetaDefender, OpenTip, PolySwarm, VirusTotal, VirusTotalHost
from .base import Source
from .community import Maltiverse, Misp, Otx, Valhalla
from .hosts import (
    AbuseIpDb,
    Dns,
    Dshield,
    Feodo,
    GreyNoise,
    MaltiverseHost,
    Network,
    OtxHost,
    Rdap,
    Shodan,
    Spamhaus,
    ThreatFoxHost,
    TorExits,
    UrlHausHost,
    UrlScan,
)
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

HOST_SOURCES: tuple[type[Source], ...] = (
    VirusTotalHost, ThreatFoxHost, UrlHausHost, Feodo, Spamhaus,
    OtxHost, MaltiverseHost, AbuseIpDb, GreyNoise, Dshield,
    Shodan, UrlScan, Dns, Network, Rdap, TorExits,
)  # fmt: skip


def build(config: Config, client: Client) -> tuple[list[Source], list[Source]]:
    """Every (file source, host source), with or without a key, minus the disabled ones."""
    misp = [Misp(config, client, instance) for instance in config.misp]
    file_side: list[Source] = [cls(config, client) for cls in FILE_SOURCES]
    file_side += misp
    file_side += [Cape(config, client, instance) for instance in config.cape]
    file_side += [OwnHashlookup(config, client, instance) for instance in config.hashlookup]
    host_side: list[Source] = [*(cls(config, client) for cls in HOST_SOURCES), *misp]
    # Files and hosts draw on the same allowance, so they have to queue together.
    pacers = {s.name: s.pacer for s in file_side}
    for source in host_side:
        source.pacer = pacers.get(source.name, source.pacer)
    return tuple([s for s in side if s.name not in config.disabled] for side in (file_side, host_side))  # type: ignore[return-value]


__all__ = ["FILE_SOURCES", "HOST_SOURCES", "Misp", "Source", "build"]
