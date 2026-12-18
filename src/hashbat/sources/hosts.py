"""Sources that know about IP addresses, domains and URLs."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

from ..config import Config
from ..dates import day, seen
from ..models import BENIGN, MALICIOUS, NEUTRAL, SUSPICIOUS, Echo
from ..net import Client, NotFound, SourceError
from ..targets import classify, host_of, registered_domain
from .abusech import AbuseCh
from .base import Dataset, Source, cves, facts, uniq
from .community import Maltiverse, Otx

NEW_DOMAIN_DAYS = 30


def product(cpe: str) -> str:
    """'nginx 1.18.0' from 'cpe:/a:f5:nginx:1.18.0' or its 2.3 form."""
    parts = cpe.removeprefix("cpe:2.3:").removeprefix("cpe:/").split(":")
    return " ".join(p.replace("_", " ") for p in parts[2:4] if p not in ("", "*", "-"))


def resolve(source: Source, name: str, record: str) -> list[str]:
    """DNS-over-HTTPS, so a lookup never touches the attacker's name server from this network."""
    reply = source.get("https://dns.google/resolve", params={"name": name, "type": record})
    if reply.get("Status") == 3:
        raise NotFound
    number = {"A": 1, "AAAA": 28, "TXT": 16, "PTR": 12, "MX": 15, "NS": 2}[record]
    return [str(a["data"]).strip('"').rstrip(".") for a in reply.get("Answer") or [] if a.get("type") == number]


class Dns(Source):
    name = "dns"
    title = "DNS"
    about = "Current addresses, mail and name servers, asked over DNS-over-HTTPS"
    accepts = ("domain", "ip")
    weight = 0.1

    def lookup(self, kind: str, value: str) -> Echo:
        if kind == "ip":
            names = resolve(self, ipaddress.ip_address(value).reverse_pointer, "PTR")
            if not names:
                raise NotFound
            return self.echo(
                headline=names[0],
                facts={"reverse_dns": names[0]},
                network=[{"kind": "hosts", "value": n} for n in names[:5]],
            )
        found = {record: resolve(self, value, record) for record in ("A", "AAAA", "MX", "NS")}
        addresses = found["A"] + found["AAAA"]
        return self.echo(
            headline=f"resolves to {addresses[0]}" + f" and {len(addresses) - 1} more" * (len(addresses) > 1)
            if addresses
            else "registered, but no address right now",
            facts=facts(
                mail_servers=", ".join(m.split()[-1] for m in found["MX"][:3]), name_servers=", ".join(found["NS"][:4])
            ),
            network=[{"kind": "resolves", "value": a} for a in addresses[:8]],
        )


class Network(Source):
    name = "asn"
    title = "Team Cymru ASN"
    about = "Who announces the address: ASN, operator, prefix, country"
    accepts = ("ip",)
    weight = 0.1

    def lookup(self, kind: str, value: str) -> Echo:
        address = ipaddress.ip_address(value)
        zone = "origin.asn.cymru.com" if address.version == 4 else "origin6.asn.cymru.com"
        labels = address.reverse_pointer.removesuffix(".in-addr.arpa").removesuffix(".ip6.arpa")
        rows = resolve(self, f"{labels}.{zone}", "TXT")
        if not rows:
            raise NotFound
        number, prefix, country, *_ = (part.strip() for part in rows[0].split("|"))
        number = number.split()[0]
        about = resolve(self, f"AS{number}.asn.cymru.com", "TXT")
        owner = about[0].split("|")[-1].strip() if about else ""
        return self.echo(
            headline=f"AS{number} {owner}",
            link=f"https://bgp.he.net/AS{number}",
            facts=facts(asn=int(number), as_name=owner, country=country, prefix=prefix),
        )


class Rdap(Source):
    name = "rdap"
    title = "RDAP"
    about = "Registration: registrar, age, owner, abuse contact"
    accepts = ("domain", "ip")
    weight = 0.45

    def lookup(self, kind: str, value: str) -> Echo:
        # rdap.org redirects to the registry in charge. No key is sent, so following is safe.
        name = registered_domain(value) if kind == "domain" else value
        hit = self.get(f"https://rdap.org/{kind}/{name}", follow=True, missing=(404, 400))
        events = {e.get("eventAction"): day(e.get("eventDate")) for e in hit.get("events") or []}
        people = {role: self._card(e) for e in self._entities(hit) for role in e.get("roles") or []}
        created = events.get("registration", "")
        if kind == "ip":
            return self.echo(
                headline=" ".join(filter(None, [hit.get("name"), hit.get("country")])),
                facts=facts(
                    network=hit.get("name"),
                    country=hit.get("country"),
                    allocated=created,
                    abuse_contact=people.get("abuse", {}).get("email"),
                ),
            )
        fresh = bool(created) and created > (datetime.now(UTC) - timedelta(days=NEW_DOMAIN_DAYS)).strftime("%Y-%m-%d")
        registrar = people.get("registrar", {}).get("fn", "")
        return self.echo(
            stance=SUSPICIOUS if fresh else NEUTRAL,
            confidence=0.7 if fresh else 0,
            headline=f"registered {created or 'on an unknown date'}" + (f" via {registrar}" if registrar else ""),
            flags=["new-domain"] if fresh else [],
            facts=facts(
                registrar=registrar,
                created=created,
                expires=events.get("expiration"),
                abuse_contact=people.get("abuse", {}).get("email"),
                status=", ".join((hit.get("status") or [])[:4]),
            ),
        )

    def _entities(self, node: dict[str, Any]) -> list[dict[str, Any]]:
        out = []
        for entity in node.get("entities") or []:
            out += [entity, *self._entities(entity)]
        return out

    @staticmethod
    def _card(entity: dict[str, Any]) -> dict[str, str]:
        rows = (entity.get("vcardArray") or [None, []])[1]
        return {r[0]: r[3] for r in rows if len(r) > 3 and isinstance(r[3], str) and r[3]}


class Shodan(Source):
    name = "shodan"
    title = "Shodan InternetDB"
    about = "Open ports, software, known vulnerabilities and host names"
    accepts = ("ip",)
    weight = 0.75

    ALARMING = {"c2", "malware", "compromised"}

    def lookup(self, kind: str, value: str) -> Echo:
        hit = self.get(f"https://internetdb.shodan.io/{value}")
        tags, ports, flaws = hit.get("tags") or [], hit.get("ports") or [], hit.get("vulns") or []
        bad = self.ALARMING & set(tags)
        return self.echo(
            stance=MALICIOUS if bad else NEUTRAL, confidence=0.85 if bad else 0,
            headline=f"{len(ports)} open ports, {len(flaws)} known flaws"
            + (f", tagged {', '.join(sorted(bad))}" if bad else ""),
            link=f"https://www.shodan.io/host/{value}", tags=uniq(tags), cves=cves(flaws),
            facts=facts(ports=", ".join(map(str, ports[:25])), software=", ".join(
                product(c) for c in (hit.get("cpes") or [])[:8])),
            network=[{"kind": "hosts", "value": h} for h in (hit.get("hostnames") or [])[:10]],
        )  # fmt: skip


class GreyNoise(Source):
    name = "greynoise"
    title = "GreyNoise"
    about = "Internet-wide scanners and common business services"
    key_name = "greynoise"
    key_required = False
    accepts = ("ip",)
    weight = 0.8

    def probe(self) -> None:
        raise SourceError("GreyNoise answers wrong keys as if there were none")

    def lookup(self, kind: str, value: str) -> Echo:
        hit = self.get(f"https://api.greynoise.io/v3/community/{value}", headers={"key": self.key} if self.key else {})
        name = hit.get("name") if hit.get("name") not in (None, "unknown") else ""
        verdict = hit.get("classification") or "unclassified"
        if hit.get("riot"):
            stance, confidence, text = BENIGN, 0.8, f"common business service{f': {name}' if name else ''}"
        elif not hit.get("noise"):
            raise NotFound
        else:
            stance, confidence = {"malicious": (MALICIOUS, 0.8), "benign": (BENIGN, 0.5)}.get(
                verdict, (SUSPICIOUS, 0.5)
            )
            text = f"{verdict} scanner{f': {name}' if name else ''}"
        return self.echo(
            stance=stance,
            confidence=confidence,
            headline=text,
            link=f"https://viz.greynoise.io/ip/{value}",
            flags=["known-service"] if hit.get("riot") else ["scanner"],
            last_seen=seen(hit.get("last_seen")),
        )


class Dshield(Source):
    name = "dshield"
    title = "SANS ISC DShield"
    about = "Attack reports and threat-feed listings from the Internet Storm Center"
    accepts = ("ip",)
    weight = 0.65

    # Feeds that describe an address without accusing it of anything
    HARMLESS = {"mastodon", "miner", "myip", "openresolver", "alltor", "torexit", "torrelay"}

    def lookup(self, kind: str, value: str) -> Echo:
        hit = self.get(f"https://isc.sans.edu/api/ip/{value}", params={"json": ""}).get("ip") or {}
        cutoff = (datetime.now(UTC) - timedelta(days=90)).strftime("%Y-%m-%d")
        feeds = hit.get("threatfeeds") or {}
        listed = [n for n, f in feeds.items() if n not in self.HARMLESS and str(f.get("lastseen", "")) >= cutoff]
        attacks = int(hit.get("attacks") or 0)
        if not listed and not attacks and not hit.get("comment"):
            raise NotFound
        bad = bool(listed or attacks)
        return self.echo(
            stance=SUSPICIOUS if bad else NEUTRAL,
            confidence=min(0.9, 0.4 + 0.1 * len(listed)) if bad else 0,
            headline=(
                f"on {len(listed)} feed{'s' * (len(listed) != 1)}, {attacks} targets attacked"
                if bad
                else str(hit.get("comment"))
            ),
            link=f"https://isc.sans.edu/ipinfo/{value}",
            tags=uniq(listed),
            facts=facts(
                asn=hit.get("as"),
                as_name=hit.get("asname"),
                country=hit.get("ascountry"),
                abuse_contact=hit.get("asabusecontact"),
            ),
            last_seen=max((str(f.get("lastseen", "")) for n, f in feeds.items() if n in listed), default=""),
        )


class Feodo(Source):
    name = "feodo"
    title = "Feodo Tracker"
    about = "Confirmed botnet command servers"
    accepts = ("ip",)
    weight = 0.95
    lineage = "abusech"

    def __init__(self, config: Config, client: Client) -> None:
        super().__init__(config, client)
        self.dataset = Dataset(self.name, "https://feodotracker.abuse.ch/downloads/ipblocklist.json", days=0.25)

    def lookup(self, kind: str, value: str) -> Echo:
        row = self.dataset.load(self.client, lambda rows: {r["ip_address"]: r for r in rows}).get(value)
        if not row:
            raise NotFound
        return self.echo(
            stance=MALICIOUS,
            confidence=0.98,
            headline=f"{row['malware']} C2 on port {row['port']}, {row['status']}",
            link=f"https://feodotracker.abuse.ch/browse/host/{value}/",
            families={row["malware"]: 1.0},
            flags=["c2-server"],
            first_seen=seen(row.get("first_seen")),
            last_seen=seen(row.get("last_online")),
        )


class Spamhaus(Source):
    name = "spamhaus"
    title = "Spamhaus DROP"
    about = "Networks hijacked or run by criminals"
    accepts = ("ip",)
    weight = 0.9

    def __init__(self, config: Config, client: Client) -> None:
        super().__init__(config, client)
        self.datasets = {
            v: Dataset(f"drop-v{v}", f"https://www.spamhaus.org/drop/drop_v{v}.json", days=1, text=True) for v in (4, 6)
        }

    @staticmethod
    def _reduce(text: str) -> list[list[str]]:
        rows = [json.loads(line) for line in text.splitlines() if line.strip()]
        return [[r["cidr"], r.get("sblid", "")] for r in rows if "cidr" in r]

    def lookup(self, kind: str, value: str) -> Echo:
        address = ipaddress.ip_address(value)
        for cidr, case in self.datasets[address.version].load(self.client, self._reduce):
            if address in ipaddress.ip_network(cidr):
                return self.echo(
                    stance=MALICIOUS,
                    confidence=0.85,
                    headline=f"{cidr} is on the DROP list ({case})",
                    link=f"https://check.spamhaus.org/results?query={case}",
                    flags=["drop-listed"],
                )
        raise NotFound


class TorExits(Source):
    name = "tor"
    title = "Tor exit list"
    about = "Is the address a Tor exit node right now?"
    accepts = ("ip",)
    weight = 0.1

    def __init__(self, config: Config, client: Client) -> None:
        super().__init__(config, client)
        self.dataset = Dataset("tor-exits", "https://check.torproject.org/torbulkexitlist", days=0.1, text=True)

    def lookup(self, kind: str, value: str) -> Echo:
        if value not in self.dataset.load(self.client, str.split):
            raise NotFound
        return self.echo(
            headline="active Tor exit node",
            flags=["tor-exit"],
            link=f"https://metrics.torproject.org/rs.html#search/{value}",
        )


class UrlScan(Source):
    name = "urlscan"
    title = "urlscan.io"
    about = "Recent public page scans that involve this indicator"
    key_name = "urlscan"
    key_required = False
    accepts = ("sha256", "domain", "ip", "url")
    pace = 1
    weight = 0.5

    def lookup(self, kind: str, value: str) -> Echo:
        field = {"sha256": "hash", "domain": "domain", "ip": "ip", "url": "page.url"}[kind]
        reply = self.get(
            "https://urlscan.io/api/v1/search/",
            params={"q": f'{field}:"{value}"', "size": 20},
            headers={"API-Key": self.key} if self.key else {},
        )
        rows = reply.get("results") or []
        if not rows:
            raise NotFound
        total = reply.get("total") or len(rows)
        pages = [r.get("page") or {} for r in rows]
        network = []
        if kind == "sha256":  # pages that served this very file
            pages = [(r.get(part) or {}).get("url") for r in rows for part in ("task", "page")]
            network = [{"kind": "served", "value": u} for u in uniq(pages)[:10]]
        about = next((p for p in pages if p.get("domain") == value or p.get("ip") == value), {})
        return self.echo(
            headline=f"{total} recent scan{'s' * (total != 1)}",
            network=network,
            link=f"https://urlscan.io/search/#{quote(f'{field}:{chr(34)}{value}{chr(34)}')}",
            facts=facts(page_title=about.get("title"), web_server=about.get("server")),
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


class AbuseIpDb(Source):
    name = "abuseipdb"
    title = "AbuseIPDB"
    about = "Crowd reports of attacks from an address"
    key_name = "abuseipdb"
    accepts = ("ip",)
    weight = 0.8

    def lookup(self, kind: str, value: str) -> Echo:
        hit = self.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": value, "maxAgeInDays": 90},
            headers={"Key": self.key, "Accept": "application/json"},
        )["data"]
        score, reports = int(hit.get("abuseConfidenceScore") or 0), int(hit.get("totalReports") or 0)
        if hit.get("isWhitelisted"):
            stance, confidence = BENIGN, 0.7
        elif score >= 50:
            stance, confidence = MALICIOUS, 0.5 + score / 220
        elif score >= 10:
            stance, confidence = SUSPICIOUS, 0.6
        elif reports or hit.get("usageType"):
            stance, confidence = NEUTRAL, 0.0
        else:
            raise NotFound
        return self.echo(
            stance=stance,
            confidence=confidence,
            headline=f"abuse score {score}%, {reports} reports in 90 days",
            link=f"https://www.abuseipdb.com/check/{value}",
            flags=["tor-exit"] if hit.get("isTor") else [],
            facts=facts(country=hit.get("countryCode"), as_name=hit.get("isp"), usage=hit.get("usageType")),
            last_seen=seen(hit.get("lastReportedAt")),
        )


class OtxHost(Otx):
    accepts = ("url", "domain", "ip")

    def lookup(self, kind: str, value: str) -> Echo:
        if kind == "ip":
            path = f"IPv{ipaddress.ip_address(value).version}/{value}"
        elif kind == "url":
            path = f"url/{quote(value, safe='')}"
        else:
            path = f"{'domain' if registered_domain(value) == value else 'hostname'}/{value}"
        reply = self.ask(path)
        trusted = [
            v
            for v in reply.get("validation") or []
            if any(w in str(v.get("name", "")).lower() for w in ("whitelist", "popular", "akamai", "majestic"))
        ]
        # The list is about the site. Popular sites serve malware from single URLs every day.
        if trusted and kind != "url":
            return self.echo(
                stance=BENIGN,
                confidence=0.6,
                headline="popular or allowlisted site, pulses ignored",
                flags=["popular"],
                link=f"https://otx.alienvault.com/indicator/{path}",
            )
        return self.digest(reply, path)


class MaltiverseHost(Maltiverse):
    about = "Aggregated blocklists for hosts and URLs"
    accepts = ("url", "domain", "ip")

    def lookup(self, kind: str, value: str) -> Echo:
        path = {"ip": "ip", "domain": "hostname", "url": "url"}[kind]
        identity = hashlib.sha256(value.encode()).hexdigest() if kind == "url" else value
        hit = self.get(
            f"https://api.maltiverse.com/{path}/{identity}",
            headers={"Authorization": f"Bearer {self.key}"} if self.key else {},
        )
        listings = hit.get("blacklist") or []
        verdict = hit.get("classification", "neutral")
        if verdict == "neutral" and not listings:
            raise NotFound
        stance, confidence = self.STANCES.get(verdict, (NEUTRAL, 0.0))
        feeds = uniq(b.get("source") for b in listings)
        return self.echo(
            stance=stance,
            confidence=confidence,
            headline=f"{verdict}, listed by {len(feeds)} feed{'s' * (len(feeds) != 1)}",
            link=f"https://maltiverse.com/{path}/{identity}",
            labels=uniq(b.get("description") for b in listings),
            tags=uniq(hit.get("tag"), 25),
            facts=facts(country=hit.get("country_code"), as_name=hit.get("as_name")),
            network=[
                {"kind": "resolves", "value": r["ip_addr"]}
                for r in (hit.get("resolved_ip") or [])[:8]
                if r.get("ip_addr")
            ],
            last_seen=seen(hit.get("modification_time")),
        )


class ThreatFoxHost(AbuseCh):
    name = "threatfox"
    title = "ThreatFox"
    about = "Known command servers, with the malware that uses them"
    accepts = ("url", "domain", "ip")
    weight = 0.92

    def lookup(self, kind: str, value: str) -> Echo:
        rows = self.ask(
            "https://threatfox-api.abuse.ch/api/v1/",
            json={"query": "search_ioc", "search_term": value, "exact_match": kind != "ip"},
        )["data"]
        if kind == "ip":  # listed as address:port, and the search is a substring match
            rows = [
                r for r in rows if isinstance(r, dict) and str(r.get("ioc", "")).rsplit(":", 1)[0].strip("[]") == value
            ]
        if not isinstance(rows, list) or not rows:
            raise NotFound
        families = {
            r["malware_printable"]: 1.0
            for r in rows
            if r.get("malware_printable") and "unknown" not in r["malware_printable"].lower()
        }
        c2 = any(r.get("threat_type") == "botnet_cc" for r in rows)
        samples = uniq(s.get("sha256_hash") for r in rows for s in r.get("malware_samples") or [])
        return self.echo(
            stance=MALICIOUS,
            confidence=max(0.5, max(int(r.get("confidence_level") or 0) for r in rows) / 100),
            headline=str(rows[0].get("threat_type_desc") or "listed indicator")[:100],
            families=families,
            link=f"https://threatfox.abuse.ch/ioc/{rows[0].get('id')}/",
            flags=["c2-server"] if c2 else [],
            tags=uniq(t for r in rows for t in r.get("tags") or []),
            network=[{"kind": "sample", "value": s} for s in samples[:10]],
            first_seen=min((d for r in rows if (d := day(r.get("first_seen")))), default=""),
            last_seen=max((day(r.get("last_seen")) for r in rows), default=""),
        )


class UrlHausHost(AbuseCh):
    name = "urlhaus"
    title = "URLhaus"
    about = "Malware download sites, their URLs and payloads"
    accepts = ("url", "domain", "ip")
    weight = 0.9

    def lookup(self, kind: str, value: str) -> Echo:
        if kind == "url":
            hit = self.ask("https://urlhaus-api.abuse.ch/v1/url/", data={"url": value})
            urls = [hit]
        else:
            hit = self.ask("https://urlhaus-api.abuse.ch/v1/host/", data={"host": value})
            urls = hit.get("urls") or []
        live = sum(u.get("url_status") == "online" for u in urls)
        payloads = hit.get("payloads") or []
        families = uniq(p.get("signature") for p in payloads)
        abused = "abused_legit" in str(hit.get("blacklists"))
        count = int(hit.get("url_count") or len(urls))
        return self.echo(
            # One bad upload does not make a hosting service malicious.
            stance=SUSPICIOUS if abused and kind != "url" else MALICIOUS,
            confidence=0.92 if live else 0.75,
            headline=f"{count} malware URL{'s' * (count != 1)}, {live} online"
            + (", on an abused legitimate site" if abused else ""),
            link=hit.get("urlhaus_reference") or "https://urlhaus.abuse.ch",
            families=dict.fromkeys(families, 1.0),
            tags=uniq(t for u in urls for t in u.get("tags") or []),
            flags=["live-delivery"] if live else [],
            network=[{"kind": "delivery", "value": u["url"]} for u in urls[:15] if u.get("url") and u["url"] != value]
            + [{"kind": "sample", "value": p["response_sha256"]} for p in payloads[:10] if p.get("response_sha256")],
            first_seen=seen(hit.get("firstseen") or hit.get("date_added")),
        )


def usable(kind: str, value: str) -> dict[str, str]:
    """Everything a host source may be asked about, given one indicator.

    A URL also answers for its host, so DNS and reputation sources that do not
    take URLs still contribute.
    """
    known = {kind: value}
    if kind == "url":
        host = host_of(value)
        known[classify(host) or "domain"] = host
    return known
