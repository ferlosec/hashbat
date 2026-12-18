"""Shared reporting: pulses, events, blocklists and rule feeds."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

from ..config import Config
from ..dates import day, seen
from ..models import BENIGN, MALICIOUS, NEUTRAL, SUSPICIOUS, Echo
from ..net import Client, KeyRejected, NotFound, QuotaReached, Resting
from .base import Source, cves, digests, facts, instance_name, uniq

_TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?")


class Otx(Source):
    name = "otx"
    title = "AlienVault OTX"
    about = "Community pulses: campaigns, families, ATT&CK techniques"
    key_name = "otx"
    key_required = False
    pace = 1
    weight = 0.6

    def probe(self) -> None:
        # Lookups treat a wrong key as no key, so ask about the account instead.
        try:
            self.get("https://otx.alienvault.com/api/v1/users/me", headers={"X-OTX-API-KEY": self.key})
        except QuotaReached:
            raise
        except Resting:
            raise KeyRejected("API key rejected") from None

    def lookup(self, kind: str, value: str) -> Echo:
        return self.digest(self.ask(f"file/{value}"), f"file/{value}")

    def ask(self, path: str) -> Any:
        try:
            return self.get(
                f"https://otx.alienvault.com/api/v1/indicators/{path}/general",
                headers={"X-OTX-API-KEY": self.key} if self.key else {},
            )
        except Resting as exc:
            raise exc if self.key else QuotaReached("anonymous quota used up, add a free OTX key") from None

    def digest(self, reply: dict[str, Any], page: str) -> Echo:
        pulses = (reply.get("pulse_info") or {}).get("pulses") or []
        cleared = any(str(f.get("assessment")).lower() == "accepted" for f in reply.get("false_positive") or [])
        if not pulses and not cleared:
            raise NotFound

        curated = sum((p.get("author") or {}).get("username") == "AlienVault" for p in pulses)
        # Clean system files land in pulses too, so a pulse is a lead and never proof on its own.
        if cleared:
            stance, confidence = BENIGN, 0.6
        else:
            stance = SUSPICIOUS if not curated else MALICIOUS
            confidence = 0.75 if curated else min(0.8, 0.3 + 0.05 * len(pulses))
        count = f"{len(pulses)}+" if len(pulses) >= 50 else str(len(pulses))
        # OTX files a hash under one of its digests and names it here, which may be one we lack.
        base = reply.get("base_indicator") or {}
        kind = {"FileHash-MD5": "md5", "FileHash-SHA1": "sha1", "FileHash-SHA256": "sha256"}.get(base.get("type"))
        return self.echo(
            stance=stance,
            confidence=confidence,
            headline=f"{count} pulse{'s' * (len(pulses) != 1)}" + (", marked false positive" if cleared else ""),
            link=f"https://otx.alienvault.com/indicator/{page}",
            pulses=[self.pulse(p) for p in pulses],
            hashes=digests({kind: base.get("indicator")}) if kind else {},
            first_seen=min((d for p in pulses if (d := day(p.get("created")))), default=""),
        )

    @staticmethod
    def pulse(raw: dict[str, Any]) -> dict[str, Any]:
        """The parts we use. They describe a campaign, so they stay apart from what is said about the file."""
        named = (
            f.get("display_name") or f.get("id") if isinstance(f, dict) else f
            for f in raw.get("malware_families") or []
        )
        return {
            "title": raw.get("name") or "",
            "link": f"https://otx.alienvault.com/pulse/{raw.get('id')}",
            "date": day(raw.get("created")),
            "indicators": int(raw.get("indicator_count") or 0),
            "families": uniq(named),
            "techniques": {t["id"]: t.get("name") or "" for t in raw.get("attack_ids") or [] if t.get("id")},
            "adversary": raw.get("adversary") or "",
            "cves": cves(raw.get("name"), raw.get("tags")),
        }


class Maltiverse(Source):
    name = "maltiverse"
    title = "Maltiverse"
    about = "Aggregated blocklists, behaviour and contacted hosts"
    key_name = "maltiverse"
    key_required = False
    accepts = ("sha256", "sha1", "md5")
    pace = 0.5
    weight = 0.7

    STANCES = {"malicious": (MALICIOUS, 0.85), "suspicious": (SUSPICIOUS, 0.7), "whitelist": (BENIGN, 0.7)}

    def lookup(self, kind: str, value: str) -> Echo:
        path = {"sha256": "sample", "sha1": "sample/sha1", "md5": "sample/md5"}[kind]
        hit = self.get(
            f"https://api.maltiverse.com/{path}/{value}",
            headers={"Authorization": f"Bearer {self.key}"} if self.key else {},
        )
        listings = hit.get("blacklist") or []
        # Unknown hashes come back as a blank "neutral" record created on the spot.
        if hit.get("classification", "neutral") == "neutral" and not (
            listings or hit.get("filename") or hit.get("size")
        ):
            raise NotFound
        stance, confidence = self.STANCES.get(hit.get("classification", ""), (NEUTRAL, 0.0))
        feeds = uniq(b.get("source") for b in listings)
        ratio = hit.get("av_ratio")
        text = f"{hit.get('classification')}, listed by {len(feeds)} feed{'s' * (len(feeds) != 1)}"
        return self.echo(
            stance=stance,
            confidence=confidence,
            headline=text + (f", AV ratio {ratio}%" if ratio else ""),
            link=f"https://maltiverse.com/sample/{hit.get('sha256', value)}",
            labels=uniq(b.get("description") for b in listings),
            tags=uniq(hit.get("tag"), 25),
            evidence=f"{hit.get('classification')}" + (f", AV {ratio}%" if ratio else ""),
            names=uniq(hit.get("filename")),
            hashes=digests(hit),
            facts=facts(
                file_type=hit.get("filetype"),
                size=hit.get("size"),
                mutexes=", ".join(uniq(hit.get("mutex"), 5)),
                processes=", ".join(uniq((p.get("name") for p in hit.get("process_list") or []), 5)),
            ),
            # Protocol decoder noise ("SURICATA IPv4 invalid checksum") says nothing about the sample.
            signals=uniq(
                a.get("description")
                for a in hit.get("network_suricata_alert") or []
                if not str(a.get("description", "")).startswith("SURICATA ")
            )[:10],
            network=[
                {"kind": "contacted", "value": str(h)}
                for h in uniq([*(hit.get("dns_request") or []), *(hit.get("contacted_host") or [])])[:20]
            ],
            cves=cves(hit.get("tag"), [b.get("description") for b in listings]),
            first_seen=day(min((b["first_seen"] for b in listings if b.get("first_seen")), default="")),
            last_seen=seen(hit.get("modification_time")),
        )


class Misp(Source):
    """One object per configured instance."""

    name = "misp"
    title = "MISP"
    about = "Events on your own or a community MISP instance"
    accepts = ("sha256", "sha1", "md5")
    weight = 0.85

    def __init__(self, config: Config, client: Client, instance: dict[str, Any]) -> None:
        self.name = instance_name("misp", instance)  # type: ignore[misc]
        super().__init__(config, client)
        self.url = str(instance["url"]).rstrip("/")
        self.key = str(instance["key"])
        self.verify = bool(instance.get("verify", True))

    def lookup(self, kind: str, value: str) -> Echo:
        reply = self.post(
            f"{self.url}/attributes/restSearch",
            verify=self.verify,
            headers={"Authorization": self.key, "Accept": "application/json"},
            json={"returnFormat": "json", "value": value, "includeEventTags": True, "limit": 100},
        )
        rows = (reply.get("response") or {}).get("Attribute") or []
        if not rows:
            raise NotFound
        events = {str(r.get("event_id")): (r.get("Event") or {}).get("info", "") for r in rows}
        tags = uniq(t.get("name") for r in rows for t in r.get("Tag") or [])
        galaxy: dict[str, list[str]] = {}
        for tag in tags:
            if match := re.match(r'misp-galaxy:([\w-]+)="(.+)"', tag):
                galaxy.setdefault(match[1], []).append(match[2])
        techniques = {}
        for pattern in galaxy.get("mitre-attack-pattern", []):
            if found := _TECHNIQUE.search(pattern):
                techniques[found.group()] = pattern.split(" - T")[0]
        actionable = any(r.get("to_ids") for r in rows)
        return self.echo(
            stance=MALICIOUS if actionable else SUSPICIOUS,
            confidence=0.85 if actionable else 0.5,
            headline=f"{len(events)} event{'s' * (len(events) != 1)}" + ("" if actionable else ", context only"),
            link=f"{self.url}/events/view/{next(iter(events))}",
            families={
                f.split(" (")[0]: 1.0 for k in ("malpedia", "ransomware", "tool", "rat") for f in galaxy.get(k, [])
            },
            actors=uniq(a for k in ("threat-actor", "mitre-intrusion-set") for a in galaxy.get(k, [])),
            tags=[t for t in tags if not t.startswith("misp-galaxy:")][:20],
            techniques=techniques,
            reports=[{"title": info, "link": f"{self.url}/events/view/{i}"} for i, info in list(events.items())[:5]],
            cves=cves(list(events.values()), tags),
        )


class Valhalla(Source):
    name = "valhalla"
    title = "Valhalla"
    about = "Nextron YARA rule matches"
    key_name = "valhalla"
    accepts = ("sha256",)
    weight = 0.85

    def lookup(self, kind: str, value: str) -> Echo:
        reply = self.post(
            "https://valhalla.nextron-systems.com/api/v1/hashinfo", data={"sha256": value, "apikey": self.key}
        )
        rows = reply.get("results") or []
        if reply.get("status") != "success" or not rows:
            raise NotFound
        rules = uniq(r.get("rulename") for r in rows)
        return self.echo(
            stance=MALICIOUS,
            confidence=min(0.95, 0.6 + 0.1 * len(rules)),
            headline=f"{len(rules)} rule{'s' * (len(rules) != 1)}: {', '.join(rules[:2])}",
            link="https://valhalla.nextron-systems.com",
            yara=rules,
            labels=rules,
            tags=uniq(t for r in rows if isinstance(r.get("tags"), list) for t in r["tags"]),
            hashes={"sha256": value},
            cves=cves(rules),
        )


class UrlScan(Source):
    name = "urlscan"
    title = "urlscan.io"
    about = "Recent public page scans that served this file"
    key_name = "urlscan"
    key_required = False
    accepts = ("sha256",)
    pace = 1
    weight = 0.5

    def lookup(self, kind: str, value: str) -> Echo:
        query = f'hash:"{value}"'
        reply = self.get(
            "https://urlscan.io/api/v1/search/",
            params={"q": query, "size": 20},
            headers={"API-Key": self.key} if self.key else {},
        )
        rows = reply.get("results") or []
        if not rows:
            raise NotFound
        total = reply.get("total") or len(rows)
        pages = [(r.get(part) or {}).get("url") for r in rows for part in ("task", "page")]
        return self.echo(
            headline=f"{total} recent scan{'s' * (total != 1)}",
            network=[{"kind": "served", "value": u} for u in uniq(pages)[:10]],
            link=f"https://urlscan.io/search/#{quote(query)}",
            reports=[
                {
                    "title": "Scan of " + str((r.get("task") or {}).get("url", ""))[:100].replace("http", "hxxp", 1),
                    "link": f"https://urlscan.io/result/{r['_id']}/",
                    "date": day((r.get("task") or {}).get("time")),
                }
                for r in rows[:2]
                if r.get("_id")
            ],
            last_seen=day((rows[0].get("task") or {}).get("time")),
        )
