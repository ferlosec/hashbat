"""Weighing the echoes.

Each hit carries a stance and a confidence, and each source has a weight.
Evidence combines as a noisy-OR: independent sources reinforce each other and
no single one can exceed its own weight. Three corrections keep that honest:

* Sources that share upstream data (a *lineage*) are not independent. The
  strongest counts in full and the others at a third.
* A file catalogued as legitimate but abusable (a vulnerable driver, a revoked
  bootloader) is held in the suspicious band. AV engines and campaign reports
  flag such files for what attackers do with them, not for what they are.
* Benign evidence pulls the score down but cannot erase strong malicious
  evidence. When both are strong the finding is flagged `contested`.

Every score is reported with the points each source contributed.
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from shlex import quote

from .campaigns import sift
from .dates import is_iso, iso_dates
from .exploits import CveBook
from .families import FamilyBook, consensus, squash
from .models import BENIGN, CONTEXT, ERROR, HIT, LINKS, MALICIOUS, MISS, SUSPICIOUS, Echo, Finding, Reason
from .sources.base import Source, uniq
from .targets import HOST_KINDS, KINDS, Target, classify, host_of

MALICIOUS_AT = 65
SUSPICIOUS_AT = 30
ABUSABLE_RANGE = (45, MALICIOUS_AT - 1)
SAME_LINEAGE = 0.35
BENIGN_PULL = 0.7


def _strengths(echoes: list[Echo], stances: dict[str, float], sources: dict[str, Source]) -> dict[str, float]:
    """Evidence strength per source, discounted within each lineage."""
    groups: dict[str, list[tuple[float, str]]] = defaultdict(list)
    for echo in echoes:
        if echo.state == HIT and echo.stance in stances:
            source = sources.get(echo.source)
            strength = (source.weight if source else 0.5) * echo.confidence * stances[echo.stance]
            lineage = (source.lineage if source else "") or echo.source
            groups[lineage].append((strength, echo.source))
    out = {}
    for members in groups.values():
        for position, (strength, name) in enumerate(sorted(members, reverse=True)):
            out[name] = min(0.99, strength * (1 if position == 0 else SAME_LINEAGE))
    return out


def _combine(strengths: dict[str, float]) -> float:
    return 1 - math.prod(1 - s for s in strengths.values())


def _share(strengths: dict[str, float], total: float) -> dict[str, int]:
    """Split `total` points between sources in proportion to their log-evidence."""
    logs = {name: -math.log(1 - s) for name, s in strengths.items() if s > 0}
    whole = sum(logs.values())
    return {name: round(total * value / whole) for name, value in logs.items()} if whole else {}


def weigh(echoes: list[Echo], sources: dict[str, Source]) -> tuple[int, str, list[Reason], list[str]]:
    """Return (score, rating, reasons, flags) for a set of echoes."""
    bad_parts = _strengths(echoes, {MALICIOUS: 1.0, SUSPICIOUS: 0.5}, sources)
    good_parts = _strengths(echoes, {BENIGN: 1.0}, sources)
    bad, good = _combine(bad_parts), _combine(good_parts)
    raw = 100 * bad * (1 - BENIGN_PULL * good)
    score = round(raw)

    flags = {flag for echo in echoes for flag in echo.flags}
    if "abusable" in flags:
        score = min(max(score, ABUSABLE_RANGE[0]), ABUSABLE_RANGE[1])
    if bad >= 0.5 and good >= 0.4:
        flags.add("contested")

    if score >= MALICIOUS_AT:
        rating = "malicious"
    elif score >= SUSPICIOUS_AT:
        rating = "suspicious"
    elif good >= 0.3 and score < 15:
        rating = "clean"
    elif any(e.state == HIT and e.source not in CONTEXT for e in echoes):
        rating = "inconclusive"
    else:
        rating = "unknown"

    scale = score / raw if raw else 1  # keeps the points adding up when a range applied
    points = _share(bad_parts, scale * 100 * bad)
    points |= {name: -value for name, value in _share(good_parts, scale * 100 * bad * BENIGN_PULL * good).items()}
    reasons = [Reason(e.source, e.stance, points.get(e.source, 0), e.headline) for e in echoes if e.state == HIT]
    reasons.sort(key=lambda r: (-abs(r.points), r.source))
    return score, rating, reasons, sorted(flags)


def _ranked(echoes: list[Echo], attribute: str, limit: int, same: Callable[[str], str] = str.lower) -> list[str]:
    """Merge a list field across echoes, values named by several sources first. `same` maps spellings to one key."""
    counts: Counter[str] = Counter()
    shown: dict[str, str] = {}
    for echo in echoes:
        held: dict[str, str] = {}
        for item in uniq(getattr(echo, attribute)):
            held.setdefault(same(item), item)
        for key, item in held.items():
            counts[key] += 1
            shown.setdefault(key, item)
    return [shown[key] for key, _ in counts.most_common(limit)]


def _reports(echoes: list[Echo]) -> list[dict[str, str]]:
    """What has been written about this, newest first. Undated references come last."""
    found: dict[str, dict[str, str]] = {}
    for echo in echoes:
        for report in echo.reports:
            date = report.get("date", "")
            title = iso_dates(report["title"], near=date)
            found.setdefault(title.lower(), {**report, "title": title, "date": date, "source": echo.source})
    return sorted(found.values(), key=lambda r: r["date"], reverse=True)[:8]


def _summary(finding: Finding, echoes: list[Echo]) -> str:
    noun = {"file": "file", "ip": "address", "domain": "domain", "url": "URL"}[finding.kind]
    asked = [e for e in echoes if e.source not in CONTEXT]
    hits = [e for e in asked if e.state == HIT]
    answered = [e for e in asked if e.state in (HIT, MISS)]
    failed = [e for e in echoes if e.state == ERROR]
    gap = f" {len(failed)} source{'s' * (len(failed) != 1)} failed to answer." if failed else ""
    if not answered:
        return f"No source that rates things gave an answer, so nothing can be said about this {noun}." + gap
    if not hits:
        seen = "has seen" if noun == "file" else "has anything on"
        nobody = f"None of the {len(answered)} sources that answered {seen} this {noun}."
        return f"{nobody} That is not a clean bill of health.{gap}"
    against = sum(e.stance in (MALICIOUS, SUSPICIOUS) for e in hits)
    verb = "knows" if len(hits) == 1 else "know"
    held = "none hold anything" if not against else f"{against} hold{'s' * (against == 1)} something"
    parts = [f"{len(hits)} of {len(answered)} sources {verb} this {noun} and {held} against it."]
    if finding.families:
        lead = finding.families[0]
        label = "Best family match is" if noun == "file" else "It is tied to"
        parts.append(f"{label} {lead.name}, named by {len(lead.sources)} source{'s' * (len(lead.sources) != 1)}.")
    if "abusable" in finding.flags:
        what = (
            "driver that attackers load to reach the kernel"
            if "byovd" in finding.flags
            else "bootloader that was revoked because it can bypass Secure Boot"
        )
        parts.append(f"It is a legitimate {what}, so what matters is why it is on the machine.")
    if "tor-exit" in finding.flags:
        parts.append("It is a Tor exit, so the traffic came from someone hiding behind it.")
    if "new-domain" in finding.flags:
        parts.append(f"The domain was registered on {finding.facts.get('created')}.")
    if "contested" in finding.flags:
        parts.append("Trusted lists also vouch for it, so check for a false positive.")
    return " ".join(parts) + gap


def commands(finding: Finding) -> dict[str, list[str]]:
    """hashbat commands worth running next, each with the sources that gave the value it pivots on."""
    if finding.kind != "file" or finding.rating in ("clean", "unknown"):
        return {}
    out: dict[str, list[str]] = {}
    stated = finding.origins.get("facts", {})
    if imphash := finding.facts.get("imphash"):
        out[f"hashbat hunt --imphash {quote(str(imphash))}"] = stated.get("imphash", [])
    for item in finding.network:
        if item["kind"] in ("c2", "contacted", "delivery") and len(out) < 3:
            value = item["value"]
            if not classify(value) and ":" in value and "://" not in value:  # address:port
                value = value.rsplit(":", 1)[0].strip("[]")
            if classify(value) in HOST_KINDS:
                out[f"hashbat hosts {quote(value)}"] = finding.origins.get("network", {}).get(item["value"], [])
    for family in finding.families[:1]:
        if not family.weak and re.fullmatch(r"[\w .-]{2,40}", family.name):
            out[f"hashbat hunt --family {quote(family.name)}"] = family.sources
    return dict(list(out.items())[:3])


def _leads(finding: Finding, echoes: list[Echo]) -> list[str]:
    """What an analyst would reasonably do next: commands to run, then advice."""
    out = list(commands(finding))
    kinds = {n["kind"] for n in finding.network}
    bad = finding.rating in ("malicious", "suspicious")
    if finding.kind == "file":
        if finding.rating == "unknown":
            out.append(
                "Unseen files can be new, targeted or simply in-house. Check where else it runs and how it arrived."
            )
        if "c2" in kinds:
            out.append("Search proxy and DNS logs for the C2 addresses listed here.")
        if "byovd" in finding.flags:
            out.append("Look for service creation that loads this driver, and check it is on your driver blocklist.")
        if "bad-bootloader" in finding.flags:
            out.append("Check that the Secure Boot revocation list (DBX) is current on affected hosts.")
        if finding.rating == "malicious" and "signed" in finding.flags:
            out.append("The file is signed. Hunt for other files from the same signer.")
    else:
        if "popular" in finding.flags:
            out.append("Popular sites host attacker content too. If you have the full URL, check that instead.")
        if bad:
            out.append(
                "Search proxy, DNS and firewall logs for this indicator, and block it if it is not shared hosting."
            )
        if "sample" in kinds:
            out.append("Check the related samples for hits on your endpoints.")
        if finding.rating == "malicious" and finding.facts.get("abuse_contact"):
            out.append(f"Report it to {finding.facts['abuse_contact']}.")
    if "live-delivery" in finding.flags:
        out.append("At least one delivery URL is still online. Block it.")
    if any(e.state == ERROR for e in echoes) and not bad:
        out.append("Some sources failed. Run it again before relying on this result.")
    return out


def _context(finding: Finding) -> list[str]:
    """Background that may matter to the case. Whether it does is the analyst's call."""
    if finding.kind != "file" or finding.rating not in ("malicious", "suspicious"):
        return []
    out = []
    for cve in finding.cves[:3]:
        known = "CISA's KEV catalogue lists it as exploited in the wild" if cve["exploited"] else ""
        likely = f"EPSS puts exploitation within 30 days at {cve['epss']:.0%}" if (cve["epss"] or 0) >= 0.1 else ""
        if known or likely:
            out.append(
                f"{cve['id']} comes from {cve['origin']}. {known or likely}. "
                "It only matters here if the affected systems lack the fix."
            )
    return out


def _attribution(finding: Finding) -> list[dict[str, str]]:
    """Every threat group tied to this, and on what grounds. None of it was observed in the file."""
    grounds: dict[str, list[str]] = {}
    shown: dict[str, str] = {}

    def add(actor: str, basis: str) -> None:
        shown.setdefault(squash(actor), actor)  # APT 29 and APT29 are one group
        grounds.setdefault(squash(actor), []).append(basis)

    for family in finding.families:
        for actor in {squash(a): a for a in family.actors}.values():
            named = f"named by {', '.join(family.sources)}"
            add(actor, f"derived from the family: Malpedia links {family.name} ({named}) to this group")
    for actor in finding.actors:
        add(actor, f"named in reports on {', '.join(finding.origins['actors'][actor])}")
    return [{"actor": shown[key], "basis": "; ".join(basis)} for key, basis in grounds.items()]


def _origins(
    echoes: list[Echo], attribute: str, values: Iterable[str], same: Callable[[str], str] = str.lower
) -> dict[str, list[str]]:
    """Which sources stand behind each value of a merged field."""
    held = [(e.source, {same(str(v).strip()) for v in getattr(e, attribute)}) for e in echoes]
    return {value: [source for source, items in held if same(value) in items] for value in values}


def _cve_origin(cve: str, echoes: list[Echo]) -> str:
    """Where a CVE was mentioned, such as 'a tag on filescan'."""
    where = [
        f"a tag on {e.source}" if cve.lower() in {t.lower() for t in e.tags} else f"a report or rule on {e.source}"
        for e in echoes
        if cve in e.cves
    ]
    return " and ".join(where)


def file_links(best: str, echoes: Iterable[Echo] = ()) -> dict[str, str]:
    """Web pages about a file, most useful first. None of them needs a key to open."""
    sha256 = len(best) == 64
    scanned = next((e.link for e in echoes if e.source == "filescan" and e.state == HIT and "/reports/" in e.link), "")
    return {
        "VirusTotal": f"https://www.virustotal.com/gui/file/{best}",
        "MalwareBazaar": f"https://bazaar.abuse.ch/sample/{best}/"
        if sha256
        else f"https://bazaar.abuse.ch/browse.php?search={KINDS[len(best)]}:{best}",
        "Triage": f"https://tria.ge/s?q={best}",
        "FileScan.IO": scanned or f"https://www.filescan.io/search-result?query={best}",
        "Hybrid Analysis": f"https://www.hybrid-analysis.com/search?query={best}",
        "ANY.RUN": f"https://app.any.run/submissions/#filehash:{best}",
        "UnpacMe": f"https://www.unpac.me/search?terms={best}",
        "OTX": f"https://otx.alienvault.com/indicator/file/{best}",
    }


def _pivots(finding: Finding) -> dict[str, str]:
    """Pages to open by hand, for services we do not query automatically."""
    value = finding.query
    if finding.kind == "file":
        return file_links(finding.hashes.get("sha256", value), finding.echoes)
    host = host_of(value)
    if finding.kind == "ip":
        return {
            "VirusTotal": f"https://www.virustotal.com/gui/ip-address/{host}",
            "Shodan": f"https://www.shodan.io/host/{host}",
            "Censys": f"https://search.censys.io/hosts/{host}",
            "AbuseIPDB": f"https://www.abuseipdb.com/check/{host}",
            "GreyNoise": f"https://viz.greynoise.io/ip/{host}",
        }
    return {
        "VirusTotal": f"https://www.virustotal.com/gui/domain/{host}",
        "urlscan.io": f"https://urlscan.io/domain/{host}",
        "Certificates": f"https://crt.sh/?q={host}",
        "Wayback Machine": f"https://web.archive.org/web/*/{host}",
    }


def conclude(
    target: Target,
    hashes: dict[str, str],
    echoes: list[Echo],
    sources: dict[str, Source],
    book: FamilyBook,
    cves: CveBook | None = None,
) -> Finding:
    """Fuse every echo about one indicator into a Finding."""
    finding = Finding(query=target.value, comment=target.comment, hashes=hashes, echoes=echoes)
    finding.kind = target.kind if target.is_host else "file"
    by_trust = sorted(
        (e for e in echoes if e.state == HIT), key=lambda e: -(sources[e.source].weight if e.source in sources else 0.5)
    )
    finding.score, finding.rating, finding.reasons, finding.flags = weigh(echoes, sources)

    stated: dict[str, list[str]] = {}
    for echo in by_trust:  # the most trusted source to state a fact wins
        for key, value in echo.facts.items():
            if key not in finding.facts:
                finding.facts[key] = value
                stated[key] = [echo.source]
        if echo.detections:
            finding.detections[echo.source] = echo.detections
    file_type = str(finding.facts.get("file_type", ""))
    # Campaign reports name the malware that used an abusable file. That is not the file's own family.
    if finding.rating not in ("clean", "unknown") and "abusable" not in finding.flags:
        weights = {name: source.weight for name, source in sources.items()}
        finding.families, finding.others = consensus(echoes, weights, book, file_type)
    # From here on an echo also carries what its usable pulses say. The originals stay in finding.echoes.
    by_trust, finding.ignored = sift(by_trust, finding.families, book, file_type)
    for echo in by_trust:
        for technique, label in echo.techniques.items():
            finding.techniques[technique] = finding.techniques.get(technique) or label

    # Aggregators tag samples with families they merely resemble. Drop those that lost the vote.
    agreed = {f.name for f in finding.families}
    finding.tags = [t for t in _ranked(by_trust, "tags", 60) if not (key := book.find(t)) or book.title(key) in agreed][
        :20
    ]
    names = _ranked(by_trust, "names", 30)
    finding.names = [n for n in names if "://" not in n][:15]
    finding.urls = [n for n in names if "://" in n][:15]
    finding.actors = [a for a in _ranked(by_trust, "actors", 30, squash) if book.is_actor(a)][:8]
    labels = [t for e in by_trust for t in uniq([*e.families, *e.engines.values(), *e.labels], 200) if t not in e.tags]
    labels = [t for t in uniq(labels, 200) if book.is_label(t)]
    finding.labels = sorted(
        labels, key=lambda t: not agreed or finding.families[0].name not in book.mined(t, file_type)
    )
    finding.yara = _ranked(by_trust, "yara", 25)
    finding.cves = (cves or CveBook(None, {})).rank(_ranked(by_trust, "cves", 25))[:12]
    finding.engines = {vendor: name for echo in reversed(by_trust) for vendor, name in echo.engines.items()}
    for cve in finding.cves:
        cve["origin"] = _cve_origin(cve["id"], by_trust)
    finding.reports = _reports(by_trust)
    seen = set()
    for item in sorted((n for e in by_trust for n in e.network), key=lambda n: LINKS.index(n["kind"])):
        if item["value"] not in seen and item["value"] != finding.query:
            seen.add(item["value"])
            finding.network.append(item)
    finding.network = finding.network[:40]

    today = datetime.now(UTC).strftime("%Y-%m-%d")

    def bound(attribute: str, choose: Callable[..., tuple[str, str]]) -> str:
        """Earliest or latest credible day, or failing that the text some source gave."""
        given = [(value, e.source) for e in by_trust if (value := getattr(e, attribute))]
        credible = [pair for pair in given if is_iso(pair[0]) and "1990" < pair[0] <= today]
        odd = [pair for pair in given if not is_iso(pair[0])]
        value, source = choose(credible) if credible else odd[0] if odd else ("", "")
        if source:
            finding.origins["seen"][attribute] = [source]
        return value

    finding.origins = {
        "facts": stated,
        "seen": {},
        "hashes": {
            kind: [e.source for e in by_trust if e.hashes.get(kind) == value and e.source != "local"]
            or (["local"] if any(e.source == "local" for e in by_trust) else [])
            for kind, value in finding.hashes.items()
        },
        "engines": {vendor: [e.source for e in by_trust if vendor in e.engines] for vendor in finding.engines},
        "names": _origins(by_trust, "names", finding.names),
        "urls": _origins(by_trust, "names", finding.urls),
        "network": {
            n["value"]: [e.source for e in by_trust if any(o["value"] == n["value"] for o in e.network)]
            for n in finding.network
        },
        **{field: _origins(by_trust, field, getattr(finding, field)) for field in ("tags", "yara", "techniques")},
        "actors": _origins(by_trust, "actors", finding.actors, squash),
        "labels": {
            label: [
                e.source
                for e in by_trust
                if label.lower() in {t.lower() for t in (*e.families, *e.engines.values(), *e.labels)}
            ]
            for label in finding.labels
        },
    }
    finding.first_seen, finding.last_seen = bound("first_seen", min), bound("last_seen", max)
    finding.attribution = _attribution(finding)
    finding.summary = _summary(finding, echoes)
    finding.leads = _leads(finding, echoes)
    finding.context = _context(finding)
    finding.pivots = _pivots(finding)
    return finding
