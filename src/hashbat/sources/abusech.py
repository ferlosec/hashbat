"""The abuse.ch family. One Auth-Key opens all four, and they share submitters."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from ..dates import day, seen
from ..models import MALICIOUS, SUSPICIOUS, Echo
from ..net import KeyRejected, NotFound, SourceError
from .base import Source, cves, digests, facts, uniq


class AbuseCh(Source):
    key_name = "abusech"
    lineage = "abusech"

    def ask(self, url: str, **kwargs: Any) -> dict[str, Any]:
        reply = self.post(url, headers={"Auth-Key": self.key}, **kwargs)
        status = str(reply.get("query_status", ""))
        if status == "ok":
            return reply
        if status.startswith(("no_result", "hash_not_found", "not_found", "illegal_hash", "file_not_found")):
            raise NotFound
        if "auth" in status or status == "no_api_key":
            raise KeyRejected("API key rejected")
        raise SourceError(f"service replied '{status[:40] or 'nothing'}'")


def _vendor_labels(node: Any) -> Iterator[str]:
    """Family names sit at different depths for every vendor, so walk for them."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("malware_family", "family_name", "detection", "threat_name", "detections"):
                yield from (v for v in (value if isinstance(value, list) else [value]) if isinstance(v, str))
            else:
                yield from _vendor_labels(value)
    elif isinstance(node, list):
        for item in node:
            yield from _vendor_labels(item)


class MalwareBazaar(AbuseCh):
    name = "malwarebazaar"
    title = "MalwareBazaar"
    about = "Confirmed malware samples with vendor intel, YARA and delivery method"
    weight = 0.92

    def lookup(self, kind: str, value: str) -> Echo:
        data = self.ask("https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": value})["data"]
        hit = data[0] if isinstance(data, list) else data
        family = hit.get("signature")
        cert = hit.get("code_sign") or {}
        if isinstance(cert, list):
            cert = cert[0] if cert else {}
        rules = hit.get("yara_rules") or []
        via = hit.get("delivery_method")
        return self.echo(
            stance=MALICIOUS,
            confidence=0.95,
            headline=f"sample on file{f' as {family}' if family else ''}{f', via {via}' if via else ''}",
            link=f"https://bazaar.abuse.ch/sample/{hit.get('sha256_hash', value)}/",
            families={family: 1.0} if family else {},
            labels=uniq(_vendor_labels(hit.get("vendor_intel"))),
            tags=uniq(hit.get("tags")),
            names=uniq([hit.get("file_name")]),
            hashes=digests(hit, md5="md5_hash", sha1="sha1_hash", sha256="sha256_hash"),
            facts=facts(
                file_type=hit.get("file_type"),
                size=hit.get("file_size"),
                imphash=hit.get("imphash"),
                ssdeep=hit.get("ssdeep"),
                tlsh=hit.get("tlsh"),
                signer=cert.get("subject_cn"),
                origin_country=hit.get("origin_country"),
                delivery=via,
            ),
            yara=uniq(r.get("rule_name") for r in rules),
            cves=cves(hit.get("tags"), [r.get("rule_name") for r in rules]),
            flags=["revoked-cert"] if cert.get("cscb_listed") else [],
            first_seen=seen(hit.get("first_seen")),
            last_seen=seen(hit.get("last_seen")),
        )


class ThreatFox(AbuseCh):
    name = "threatfox"
    title = "ThreatFox"
    about = "Command-and-control indicators tied to the sample"
    accepts = ("sha256", "md5")
    weight = 0.9

    def lookup(self, kind: str, value: str) -> Echo:
        rows = self.ask("https://threatfox-api.abuse.ch/api/v1/", json={"query": "search_hash", "hash": value})["data"]
        if not isinstance(rows, list) or not rows:
            raise NotFound
        top = max(int(r.get("confidence_level") or 0) for r in rows)
        families = {
            r["malware_printable"]: 1.0
            for r in rows
            if r.get("malware_printable") and "unknown" not in r["malware_printable"].lower()
        }
        return self.echo(
            stance=MALICIOUS,
            confidence=max(0.5, top / 100),
            headline=f"{len(rows)} linked indicator{'s' * (len(rows) != 1)}",
            link=f"https://threatfox.abuse.ch/ioc/{rows[0].get('id')}/",
            families=families,
            tags=uniq(t for r in rows for t in r.get("tags") or []),
            network=[
                {"kind": "c2" if r.get("threat_type") == "botnet_cc" else "delivery", "value": r["ioc"]}
                for r in rows[:30]
                if r.get("ioc") and "hash" not in str(r.get("ioc_type"))
            ],
            first_seen=min((d for r in rows if (d := day(r.get("first_seen")))), default=""),
        )


class UrlHaus(AbuseCh):
    name = "urlhaus"
    title = "URLhaus"
    about = "URLs seen delivering the file"
    accepts = ("sha256", "md5")
    weight = 0.88

    def lookup(self, kind: str, value: str) -> Echo:
        hit = self.ask("https://urlhaus-api.abuse.ch/v1/payload/", data={f"{kind}_hash": value})
        urls = hit.get("urls") or []
        live = sum(u.get("url_status") == "online" for u in urls)
        family = hit.get("signature")
        return self.echo(
            stance=MALICIOUS,
            confidence=0.9,
            headline=f"served from {len(urls)} URL{'s' * (len(urls) != 1)}, {live} online",
            link=f"https://urlhaus.abuse.ch/browse.php?search={hit.get('sha256_hash', value)}",
            families={family: 1.0} if family else {},
            names=uniq(u.get("filename") for u in urls),
            hashes=digests(hit, md5="md5_hash", sha256="sha256_hash"),
            facts=facts(
                file_type=hit.get("file_type"),
                size=int(hit.get("file_size") or 0),
                imphash=hit.get("imphash"),
                ssdeep=hit.get("ssdeep"),
                tlsh=hit.get("tlsh"),
            ),
            network=[{"kind": "delivery", "value": u["url"]} for u in urls[:30] if u.get("url")],
            flags=["live-delivery"] if live else [],
            first_seen=seen(hit.get("firstseen")),
            last_seen=seen(hit.get("lastseen")),
        )


class Yaraify(AbuseCh):
    name = "yaraify"
    title = "YARAify"
    about = "YARA and ClamAV matches, including on unpacked layers"
    weight = 0.55

    def lookup(self, kind: str, value: str) -> Echo:
        data = self.ask("https://yaraify-api.abuse.ch/api/v1/", json={"query": "lookup_hash", "search_term": value})[
            "data"
        ]
        if not isinstance(data, dict):
            raise NotFound
        meta, tasks = data.get("metadata") or {}, data.get("tasks") or []
        matches = [m for t in tasks for m in (t.get("static_results") or [])]
        matches += [
            m for t in tasks for u in t.get("unpack_results") or [] for m in u.get("unpacked_yara_matches") or []
        ]
        rules = uniq(m.get("rule_name") for m in matches if m.get("rule_name") != "xxx")
        clam = uniq(c for t in tasks for c in t.get("clamav_results") or [])
        # Plenty of YARA rules only describe a file. ClamAV names are actual detections.
        detected = [c for c in clam if not c.startswith("PUA.")]
        return self.echo(
            stance=SUSPICIOUS if not detected else MALICIOUS,
            confidence=0.8 if detected else 0.4,
            headline=f"{len(rules)} YARA, {len(clam)} ClamAV match{'es' * (len(clam) != 1)}",
            link=f"https://yaraify.abuse.ch/sample/{meta.get('sha256_hash', value)}/",
            labels=detected + rules,
            yara=rules,
            names=uniq(t.get("file_name") for t in tasks),
            hashes=digests(meta, md5="md5_hash", sha1="sha1_hash", sha256="sha256_hash"),
            facts=facts(
                file_type=meta.get("file_type_mime"),
                size=meta.get("file_size"),
                imphash=meta.get("imphash"),
                ssdeep=meta.get("ssdeep"),
                tlsh=meta.get("tlsh"),
            ),
            cves=cves(rules),
            first_seen=seen(meta.get("first_seen")),
            last_seen=seen(meta.get("last_seen")),
        )
