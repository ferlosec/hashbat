"""Multi-engine scanners and vendor reputation."""

from __future__ import annotations

import base64
from typing import Any

from ..dates import day, seen
from ..models import BENIGN, MALICIOUS, NEUTRAL, SUSPICIOUS, Echo
from ..net import NotFound, SourceError
from .base import Source, cves, digests, engines, facts, uniq

VT = "https://www.virustotal.com/api/v3"
VENDORS = ("Microsoft", "Kaspersky", "CrowdStrike", "ESET-NOD32", "Symantec", "Sophos", "TrendMicro", "BitDefender")


def digest_file(a: dict[str, Any], value: str, vendors: tuple[str, ...] = VENDORS) -> dict[str, Any]:
    """Echo fields from a VirusTotal file object's attributes."""
    stats = a.get("last_analysis_stats") or {}
    bad = stats.get("malicious", 0) + stats.get("suspicious", 0)
    total = bad + stats.get("undetected", 0) + stats.get("harmless", 0)
    stance, confidence = engines(bad, total)

    threat = a.get("popular_threat_classification") or {}
    ranked = threat.get("popular_threat_name") or []
    top = max((n.get("count", 0) for n in ranked), default=0)
    families = {n["value"]: n.get("count", 0) / top for n in ranked[:4] if n.get("value") and top}

    results = a.get("last_analysis_results") or {}
    signature = a.get("signature_info") or {}
    verified = str(signature.get("verified") or "").lower()
    flags = []
    if "revoked" in verified:
        flags.append("revoked-cert")
    elif "expired" in verified or "not within its validity" in verified:
        flags.append("expired-cert")
    elif verified == "signed":
        flags.append("signed")
    elif verified:
        flags.append("bad-signature")
    if a.get("trusted_verdict") or "trusted" in (a.get("tags") or []):
        flags.append("vendor-trusted")
        if bad <= 2:
            stance, confidence = BENIGN, 0.8
    headline = f"{bad}/{total} engines"
    if threat.get("suggested_threat_label"):
        headline += f", {threat['suggested_threat_label']}"
    if vendors == ("ALL",):
        vendors = tuple(results)
    return {
        "stance": stance,
        "confidence": confidence,
        "headline": headline,
        "detections": (bad, total),
        "link": f"https://www.virustotal.com/gui/file/{a.get('sha256', value)}",
        "families": families,
        "labels": [r["result"] for r in results.values() if r.get("result")],
        "engines": {v: results[v]["result"] for v in vendors if (results.get(v) or {}).get("result")},
        "tags": uniq(a.get("tags")),
        "names": uniq([a.get("meaningful_name"), *(a.get("names") or [])]),
        "hashes": digests(a),
        "facts": facts(
            file_type=a.get("type_description"),
            size=a.get("size"),
            ssdeep=a.get("ssdeep"),
            tlsh=a.get("tlsh"),
            imphash=(a.get("pe_info") or {}).get("imphash"),
            vhash=a.get("vhash"),
            signer=str(signature.get("signers") or "").split(";")[0].strip(),
            product=signature.get("product"),
            description=signature.get("description"),
            original_name=signature.get("original name"),
            copyright=signature.get("copyright"),
            compiled=day((a.get("pe_info") or {}).get("timestamp")),
            submissions=a.get("times_submitted"),
        ),
        "yara": uniq(r.get("rule_name") for r in a.get("crowdsourced_yara_results") or []),
        "cves": cves(a.get("tags")),
        "flags": flags,
        "first_seen": day(a.get("first_submission_date")),
        "last_seen": day(a.get("last_submission_date")),
    }


class VirusTotal(Source):
    name = "virustotal"
    title = "VirusTotal"
    about = "70+ AV engines, signatures, crowdsourced YARA; behaviour and comments with --deep"
    key_name = "virustotal"
    pace = 15
    weight = 0.95
    lineage = "virustotal"

    def ask(self, path: str, **params: Any) -> Any:
        return self.get(f"{VT}/{path}", headers={"x-apikey": self.key}, params=params).get("data")

    def more(self, path: str, **params: Any) -> Any:
        """An extra that may be missing, or reserved for paying users, without spoiling the main answer."""
        try:
            return self.ask(path, **params) or []
        except (NotFound, SourceError):
            return []

    def lookup(self, kind: str, value: str) -> Echo:
        vendors = tuple(self.config.vendors) or VENDORS
        echo = self.echo(**digest_file(self.ask(f"files/{value}")["attributes"], value, vendors))
        if self.config.deep:
            self._deepen(echo, value)
        return echo

    def _deepen(self, echo: Echo, value: str) -> None:
        """Sandbox techniques, contacted hosts and community comments: four more requests."""
        trees = self.more(f"files/{value}/behaviour_mitre_trees") or {}
        for sandbox in trees.values():
            for tactic in sandbox.get("tactics") or []:
                echo.techniques.update({t["id"]: t.get("name", "") for t in tactic.get("techniques") or []})
        for relation in ("contacted_domains", "contacted_ips"):
            for row in self.more(f"files/{value}/{relation}", limit=10):
                stats = (row.get("attributes") or {}).get("last_analysis_stats") or {}
                # Samples also call Windows Update. Only call it C2 if engines object to the host itself.
                link = "c2" if stats.get("malicious", 0) >= 5 else "contacted"
                echo.network.append({"kind": link, "value": row["id"]})
        comments = self.more(f"files/{value}/comments", limit=20)
        echo.tags = uniq([*echo.tags, *(t for c in comments for t in c["attributes"].get("tags") or [])])
        if comments:
            echo.facts["comments"] = len(comments)
            echo.reports += [
                {
                    "title": " ".join(c["attributes"].get("text", "").split())[:140],
                    "link": f"https://www.virustotal.com/gui/file/{value}/community",
                    "date": day(c["attributes"].get("date")),
                }
                for c in comments[:3]
            ]


class VirusTotalHost(VirusTotal):
    about = "Engine verdicts for hosts and URLs; DNS history and related files with --deep"
    accepts = ("url", "domain", "ip")

    def lookup(self, kind: str, value: str) -> Echo:
        identity = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=") if kind == "url" else value
        path = {"ip": "ip_addresses", "domain": "domains", "url": "urls"}[kind] + f"/{identity}"
        a = self.ask(path)["attributes"]
        stats = a.get("last_analysis_stats") or {}
        bad = stats.get("malicious", 0) + stats.get("suspicious", 0)
        total = bad + stats.get("undetected", 0) + stats.get("harmless", 0)
        stance, confidence = engines(bad, total)
        echo = self.echo(
            stance=stance,
            confidence=confidence if bad else 0.3,
            detections=(bad, total),
            headline=f"{bad}/{total} engines" + (f", reputation {a['reputation']}" if a.get("reputation") else ""),
            link=f"https://www.virustotal.com/gui/{ {'ip': 'ip-address'}.get(kind, kind) }/{identity}",
            tags=uniq([*(a.get("tags") or []), *(a.get("categories") or {}).values()]),
            facts=facts(
                country=a.get("country"),
                as_name=a.get("as_owner"),
                asn=a.get("asn"),
                registrar=a.get("registrar"),
                created=day(a.get("creation_date")),
                page_title=a.get("title"),
                final_url=a.get("last_final_url") if a.get("last_final_url") != value else None,
            ),
            network=[
                {"kind": "resolves", "value": r["value"]}
                for r in a.get("last_dns_records") or []
                if r.get("type") in ("A", "AAAA")
            ],
            last_seen=seen(a.get("last_analysis_date")),
        )
        if self.config.deep and kind != "url":
            other = "ip_address" if kind == "domain" else "host_name"
            link = "resolves" if kind == "domain" else "hosts"
            for row in self.more(f"{path}/resolutions", limit=10):
                if found := (row.get("attributes") or {}).get(other):
                    echo.network.append({"kind": link, "value": found})
            echo.network += [
                {"kind": "sample", "value": r["id"]}
                for r in self.more(f"{path}/communicating_files", limit=10)
                if r.get("id")
            ]
        return echo


class MetaDefender(Source):
    name = "metadefender"
    title = "MetaDefender"
    about = "OPSWAT multi-engine scan results"
    key_name = "metadefender"
    weight = 0.8

    def lookup(self, kind: str, value: str) -> Echo:
        reply = self.get(f"https://api.metadefender.com/v4/hash/{value}", headers={"apikey": self.key})
        scan, info = reply.get("scan_results") or {}, reply.get("file_info") or {}
        details = list((scan.get("scan_details") or {}).values())
        # Engine result codes: 0 clean, 1 infected, 2 suspicious. The rest mean "did not scan".
        bad = sum(d.get("scan_result_i") in (1, 2) for d in details)
        total = sum(d.get("scan_result_i") in (0, 1, 2) for d in details)
        if not details:
            bad, total = scan.get("total_detected_avs", 0), scan.get("total_avs", 0)
        stance, confidence = engines(bad, total)
        return self.echo(
            stance=stance,
            confidence=confidence,
            headline=f"{bad}/{total} engines",
            detections=(bad, total),
            link=f"https://metadefender.com/results/hash/{value}",
            labels=uniq(d.get("threat_found") for d in details),
            names=uniq([info.get("display_name")]),
            hashes=digests(info),
            facts=facts(file_type=info.get("file_type_description"), size=info.get("file_size")),
            last_seen=seen(scan.get("start_time")),
        )


class OpenTip(Source):
    name = "opentip"
    title = "Kaspersky OpenTIP"
    about = "Kaspersky file reputation, detections and popularity"
    key_name = "opentip"
    weight = 0.85

    ZONES = {
        "Red": (MALICIOUS, 0.95, "classified as malware"),
        "Yellow": (SUSPICIOUS, 0.8, "adware or riskware"),
        "Green": (BENIGN, 0.7, "clean or no threats detected"),
        "Grey": (NEUTRAL, 0.0, "not categorised"),
    }

    def lookup(self, kind: str, value: str) -> Echo:
        reply = self.get(
            "https://opentip.kaspersky.com/api/v1/search/hash",
            params={"request": value},
            headers={"x-api-key": self.key},
            missing=(404, 400),
        )
        info = reply.get("FileGeneralInfo") or {}
        zone = reply.get("Zone", "Grey")
        if zone == "Grey" and not info.get("Size"):
            raise NotFound
        stance, confidence, text = self.ZONES.get(zone, self.ZONES["Grey"])
        found = uniq(d.get("DetectionName") for d in reply.get("DetectionsInfo") or [])
        return self.echo(
            stance=stance,
            confidence=confidence,
            headline=found[0] if found else text,
            labels=found,
            link=f"https://opentip.kaspersky.com/{value}/",
            hashes=digests(info, md5="Md5", sha1="Sha1", sha256="Sha256"),
            facts=facts(
                file_type=info.get("Type"),
                size=info.get("Size"),
                signer=info.get("Signer"),
                packer=info.get("Packer"),
                popularity=info.get("HitsCount"),
            ),
            first_seen=seen(info.get("FirstSeen")),
            last_seen=seen(info.get("LastSeen")),
        )


class PolySwarm(Source):
    name = "polyswarm"
    title = "PolySwarm"
    about = "Engine marketplace verdicts and PolyScore"
    key_name = "polyswarm"
    weight = 0.75

    def lookup(self, kind: str, value: str) -> Echo:
        reply = self.get(
            f"https://api.polyswarm.network/v3/search/hash/{kind}",
            params={"hash": value, "community": "default"},
            headers={"Authorization": self.key},
        )
        results = reply.get("result") or []
        if isinstance(results, dict):
            results = [results]
        if not results:
            raise NotFound
        hit = results[0]
        tally = hit.get("detections") or {}
        bad, total = tally.get("malicious", 0), tally.get("total", 0)
        stance, confidence = engines(bad, total)
        score = hit.get("polyscore")
        if score is not None and stance == MALICIOUS:
            confidence = min(confidence, max(0.3, float(score)))
        text = f"{bad}/{total} engines" + (f", PolyScore {float(score):.2f}" if score is not None else "")
        pe = next((m.get("tool_metadata") or {} for m in hit.get("metadata") or [] if m.get("tool") == "pefile"), {})
        return self.echo(
            stance=stance,
            confidence=confidence,
            headline=text,
            detections=(bad, total) if total else None,
            link=f"https://polyswarm.network/scan/results/file/{hit.get('sha256', value)}",
            labels=uniq(
                (a.get("metadata") or {}).get("malware_family") for a in hit.get("assertions") or [] if a.get("verdict")
            ),
            names=uniq([hit.get("filename")]),
            hashes=digests(hit),
            facts=facts(file_type=hit.get("extended_type"), size=hit.get("size"), imphash=pe.get("imphash")),
            first_seen=seen(hit.get("first_seen")),
            last_seen=seen(hit.get("last_seen")),
        )
