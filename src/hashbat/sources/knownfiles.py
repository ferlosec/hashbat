"""Known-file lists: legitimate software, flagged hashes, and abusable drivers."""

from __future__ import annotations

import re
from typing import Any, ClassVar

from ..config import Config
from ..dates import day, seen
from ..models import BENIGN, MALICIOUS, NEUTRAL, SUSPICIOUS, Echo
from ..net import Client, NotFound
from .base import Dataset, Source, cves, digests, facts, instance_name, uniq


class Hashlookup(Source):
    name = "hashlookup"
    title = "CIRCL hashlookup"
    about = "NSRL and distribution packages: is this ordinary software?"
    lineage = "malshare"  # where its malicious flags come from
    weight = 0.85
    url = "https://hashlookup.circl.lu"
    headers: ClassVar[dict[str, str]] = {}

    def lookup(self, kind: str, value: str) -> Echo:
        hit = self.get(f"{self.url}/lookup/{kind}/{value}", missing=(404, 400), headers=self.headers)
        trust = int(hit.get("hashlookup:trust") or 50)
        flagged = hit.get("KnownMalicious")
        product = hit.get("ProductCode")
        product = product.get("ProductName") if isinstance(product, dict) else hit.get("PackageName")
        origin = hit.get("source") or hit.get("db") or "known-file set"
        if flagged and product:
            stance, confidence, text = NEUTRAL, 0.0, f"packaged software, also in the {flagged} collection"
        elif flagged:
            # This flag means the file was uploaded to a malware collection, and those hold harmless files too.
            stance, confidence, text = SUSPICIOUS, 0.6, f"in the {flagged} collection"
        elif trust >= 50:
            # NSRL records what exists, not what is good, so this is strong but never absolute.
            stance, confidence, text = BENIGN, min(0.95, 0.45 + trust / 200), f"known software, trust {trust}/100"
        else:
            stance, confidence, text = NEUTRAL, 0.0, f"known file, low trust {trust}/100"
        return self.echo(
            stance=stance,
            confidence=confidence,
            headline=text + (f", {product}" if product else ""),
            evidence=f"in {flagged} collection" if flagged and not product else "",
            link=f"{self.url}/lookup/{kind}/{value}",
            names=uniq([hit.get("FileName")]),
            hashes=digests(hit, md5="MD5", sha1="SHA-1", sha256="SHA-256"),
            facts=facts(
                size=int(hit.get("FileSize") or 0),
                product=product,
                known_set=str(origin),
                file_type=hit.get("mimetype"),
                tlsh=hit.get("TLSH"),
                ssdeep=hit.get("SSDEEP"),
                packages=int(hit.get("hashlookup:parent-total") or 0),
            ),
            flags=[] if flagged or trust < 50 else ["known-software"],
        )


class OwnHashlookup(Hashlookup):
    """A hashlookup server you run yourself, for your own gold images and allowlists."""

    title = "hashlookup (own)"
    about = "Your own hashlookup server"
    lineage = ""

    def __init__(self, config: Config, client: Client, instance: dict[str, Any]) -> None:
        self.name = instance_name("hashlookup", instance)  # type: ignore[misc]
        super().__init__(config, client)
        self.url = str(instance["url"]).rstrip("/")
        if instance.get("key"):
            self.headers = {"Authorization": str(instance["key"])}  # type: ignore[misc]


class Cymru(Source):
    name = "cymru"
    title = "Team Cymru MHR"
    about = "Malware Hash Registry: AV detection rate, asked over DNS-over-HTTPS"
    accepts = ("sha1", "md5")
    weight = 0.75

    def lookup(self, kind: str, value: str) -> Echo:
        reply = self.get("https://dns.google/resolve", params={"name": f"{value}.hash.cymru.com", "type": "TXT"})
        for answer in reply.get("Answer") or []:
            if match := re.fullmatch(r'"?(\d+)\s+(\d+)"?', str(answer.get("data", "")).strip()):
                rate = int(match[2])
                stance = MALICIOUS if rate >= 25 else SUSPICIOUS
                return self.echo(
                    stance=stance,
                    confidence=min(0.95, 0.4 + rate / 180) if rate >= 25 else 0.5,
                    headline=f"{rate}% AV detection rate",
                    evidence=f"AV {rate}%",
                    facts={"av_rate": rate},
                    link="https://hash.cymru.com",
                    hashes={kind: value},
                    last_seen=day(int(match[1])),
                )
        raise NotFound


_HUNTING_NAME = re.compile(r"(driver|bootloader)_[0-9a-f]{8}\.\w+", re.I)


class _AbusableFiles(Source):
    """Shared logic for the LOLDrivers and Bootloaders.io catalogues."""

    url: ClassVar[str]
    page: ClassVar[str]
    flag: ClassVar[str]
    noun: ClassVar[str]

    def __init__(self, config: Config, client: Client) -> None:
        super().__init__(config, client)
        self.dataset = Dataset(f"{self.name}-2", self.url)  # -2: the reduced form gained fields

    @staticmethod
    def _reduce(entries: list[dict[str, Any]]) -> dict[str, Any]:
        """Keep what we show and index it by hash; the raw catalogues run to tens of megabytes."""
        records, index = [], {}
        for entry in entries:
            number = len(records)
            records.append(
                {
                    "id": entry.get("Id"),
                    "category": entry.get("Category") or "",
                    "tags": entry.get("Tags") or [],
                    "mitre": entry.get("MitreID") or "",
                    "created": entry.get("Created"),
                    "cves": cves(
                        entry.get("CVE"), entry.get("Resources"), (entry.get("Commands") or {}).get("Description")
                    ),
                    "usecase": (entry.get("Commands") or {}).get("Usecase") or "",
                    "resources": [r for r in entry.get("Resources") or [] if str(r).startswith("http")][:3],
                }
            )
            for sample in entry.get("KnownVulnerableSamples") or []:
                hashes = digests(sample, md5="MD5", sha1="SHA1", sha256="SHA256")
                # The catalogue moved what it found out about each file under ResearchEvidence.
                about = {**sample, **(sample.get("ResearchEvidence") or {})}
                signer = about.get("Publisher") or about.get("Signature") or ""
                detail = {
                    "entry": number,
                    "hashes": hashes,
                    "name": about.get("Filename") or about.get("OriginalFilename") or "",
                    "company": about.get("Company") or "",
                    "description": about.get("Description") or "",
                    "imphash": about.get("Imphash") or "",
                    "original_name": about.get("OriginalFilename") or "",
                    "product": about.get("Product") or "",
                    "signer": ", ".join(signer) if isinstance(signer, list) else str(signer),
                    "compiled": day(about.get("CreationTimestamp")),
                }
                for value in hashes.values():
                    index[value] = detail
        return {"records": records, "index": index}

    def lookup(self, kind: str, value: str) -> Echo:
        data = self.dataset.load(self.client, self._reduce)
        sample = data["index"].get(value)
        if not sample:
            raise NotFound
        entry = data["records"][sample["entry"]]
        outright = "malicious" in entry["category"].lower()
        technique = entry["mitre"] if re.fullmatch(r"T\d{4}(\.\d{3})?", entry["mitre"]) else ""
        return self.echo(
            stance=MALICIOUS if outright else SUSPICIOUS,
            confidence=0.95,
            headline=f"malicious {self.noun}" if outright else (entry["category"] or f"abusable {self.noun}"),
            link=self.page.format(id=entry["id"]),
            flags=[self.flag] if outright else [self.flag, "abusable"],
            # Tags such as driver_090d409f.sys are names to hunt for, not names the file went by.
            names=uniq([sample["name"], *(t for t in entry["tags"] if not _HUNTING_NAME.fullmatch(t))]),
            hashes=sample["hashes"],
            facts=facts(
                company=sample["company"],
                description=sample["description"],
                imphash=sample["imphash"],
                original_name=sample.get("original_name"),
                product=sample.get("product"),
                signer=sample.get("signer"),
                compiled=sample.get("compiled"),
            ),
            techniques={technique: ""} if technique else {},
            cves=entry["cves"],
            reports=[{"title": r, "link": r} for r in entry["resources"]],
            first_seen=seen(entry["created"]),
        )


class LolDrivers(_AbusableFiles):
    name = "loldrivers"
    title = "LOLDrivers"
    about = "Vulnerable and malicious Windows drivers (BYOVD)"
    url = "https://www.loldrivers.io/api/drivers.json"
    page = "https://www.loldrivers.io/drivers/{id}/"
    flag = "byovd"
    noun = "driver"
    weight = 0.9


class Bootloaders(_AbusableFiles):
    name = "bootloaders"
    title = "Bootloaders.io"
    about = "Revoked and malicious UEFI bootloaders"
    url = "https://www.bootloaders.io/api/bootloaders.json"
    page = "https://www.bootloaders.io/bootloaders/{id}/"
    flag = "bad-bootloader"
    noun = "bootloader"
    weight = 0.9
