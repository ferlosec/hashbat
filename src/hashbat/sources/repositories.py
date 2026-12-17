"""Sample collections. Being in one means someone found the file interesting."""

from __future__ import annotations

from ..dates import seen
from ..models import BENIGN, MALICIOUS, NEUTRAL, SUSPICIOUS, Echo
from ..net import NotFound, Resting, SourceError
from .base import Source, digests, engines, facts, uniq


class MalShare(Source):
    name = "malshare"
    title = "MalShare"
    about = "Public malware repository, with sample origins"
    key_name = "malshare"
    weight = 0.55
    lineage = "malshare"

    def lookup(self, kind: str, value: str) -> Echo:
        hit = self.get("https://malshare.com/api.php", params={"api_key": self.key, "action": "details", "hash": value})
        if not isinstance(hit, dict) or "ERROR" in hit:
            text = str(hit.get("ERROR") if isinstance(hit, dict) else hit).lower()
            if "account" in text or "api key" in text or "api_key" in text:
                raise Resting("API key rejected")
            if "limit" in text or "quota" in text:
                raise Resting("rate limit or quota reached")
            raise NotFound
        origins = uniq(hit.get("SOURCES"))
        hashes = digests(hit, md5="MD5", sha1="SHA1", sha256="SHA256")
        return self.echo(
            stance=SUSPICIOUS,
            confidence=0.8,
            headline="sample available",
            link=f"https://malshare.com/sample.php?action=detail&hash={hashes.get('md5', value)}",
            names=uniq(hit.get("FILENAMES")),
            hashes=hashes,
            facts=facts(file_type=hit.get("F_TYPE"), ssdeep=hit.get("SSDEEP")),
            network=[{"kind": "delivery", "value": o} for o in origins if o.startswith("http")][:20],
        )


class VirusShare(Source):
    name = "virusshare"
    title = "VirusShare"
    about = "Large malware corpus with archived AV results"
    key_name = "virusshare"
    pace = 15
    weight = 0.75
    lineage = "virustotal"  # its detections are archived VirusTotal scans

    def lookup(self, kind: str, value: str) -> Echo:
        reply = self.client.request(
            "GET", "https://virusshare.com/apiv2/file", pacer=self.pacer, params={"apikey": self.key, "hash": value}
        )
        if reply.status_code == 204:
            raise Resting("rate limit or quota reached")
        try:
            hit = reply.json()
        except ValueError:
            raise SourceError("reply was not JSON") from None
        if hit.get("response") not in (1, 2):
            raise NotFound
        scans = ((hit.get("virustotal") or {}).get("scans") or {}).values()
        bad = sum(bool(s.get("detected")) for s in scans)
        if scans:
            stance, confidence = engines(bad, len(scans))
        else:
            stance, confidence = (MALICIOUS, 0.6) if hit["response"] == 1 else (BENIGN, 0.3)
        return self.echo(
            stance=stance,
            confidence=confidence,
            detections=(bad, len(scans)) if scans else None,
            headline=f"{bad}/{len(scans)} engines in archived scan" if scans else "sample on file",
            link="https://virusshare.com",
            labels=uniq(s.get("result") for s in scans),
            hashes=digests(hit),
            facts=facts(file_type=hit.get("filetype"), size=hit.get("size"), ssdeep=hit.get("ssdeep")),
        )


class Mwdb(Source):
    name = "mwdb"
    title = "MWDB"
    about = "CERT Polska malware database: tags and parsed configurations"
    key_name = "mwdb"
    weight = 0.8

    def lookup(self, kind: str, value: str) -> Echo:
        hit = self.get(f"https://mwdb.cert.pl/api/file/{value}", headers={"Authorization": f"Bearer {self.key}"})
        tags = uniq(t.get("tag") for t in hit.get("tags") or [])
        config = hit.get("latest_config") or {}
        family = config.get("family")
        stance, confidence = (MALICIOUS, 0.95) if family else (SUSPICIOUS, 0.5) if tags else (NEUTRAL, 0.0)
        return self.echo(
            stance=stance,
            confidence=confidence,
            headline=f"{family} config extracted" if family else "sample on file",
            link=f"https://mwdb.cert.pl/file/{hit.get('sha256', value)}",
            families={family: 1.0} if family else {},
            labels=tags,
            tags=tags,
            names=uniq([hit.get("file_name"), *(hit.get("alt_names") or [])]),
            hashes=digests(hit),
            facts=facts(file_type=hit.get("file_type"), size=hit.get("file_size"), ssdeep=hit.get("ssdeep")),
            first_seen=seen(hit.get("upload_time")),
        )
