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
from collections import Counter, defaultdict
from datetime import UTC, datetime

from .exploits import CveBook
from .families import FamilyBook, consensus
from .models import BENIGN, CONTEXT, ERROR, HIT, LINKS, MALICIOUS, MISS, SUSPICIOUS, Echo, Finding, Reason
from .sources.base import Source, uniq
from .targets import KINDS, Target, host_of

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


def _ranked(echoes: list[Echo], attribute: str, limit: int) -> list[str]:
    """Merge a list field across echoes, values named by several sources first."""
    counts: Counter[str] = Counter()
    shown: dict[str, str] = {}
    for echo in echoes:
        for item in uniq(getattr(echo, attribute)):
            counts[item.lower()] += 1
            shown.setdefault(item.lower(), item)
    return [shown[key] for key, _ in counts.most_common(limit)]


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


def _leads(finding: Finding, echoes: list[Echo]) -> list[str]:
    """What an analyst would reasonably do next."""
    out = []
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
        if finding.facts.get("imphash") and bad:
            out.append(f"Find siblings: hashbat hunt imphash:{finding.facts['imphash']}")
        exploited = [c["id"] for c in finding.cves if c["exploited"]]
        if exploited and bad:
            out.append(f"Patch {', '.join(exploited[:3])} first. CISA says attackers already use it.")
        elif finding.cves and bad:
            out.append(f"Confirm patching for {', '.join(c['id'] for c in finding.cves[:3])}.")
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


def _pivots(finding: Finding) -> dict[str, str]:
    """Pages to open by hand, for services we do not query automatically."""
    value = finding.query
    if finding.kind == "file":
        best = finding.hashes.get("sha256", value)
        return {
            "VirusTotal": f"https://www.virustotal.com/gui/file/{best}",
            "ANY.RUN": f"https://any.run/report/{best}",
            "Joe Sandbox": f"https://www.joesandbox.com/search?q={best}",
            "MalwareBazaar": f"https://bazaar.abuse.ch/browse.php?search={KINDS[len(best)]}:{best}",
            "Triage": f"https://tria.ge/s?q={best}",
        }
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

    for echo in by_trust:  # the most trusted source to state a fact wins
        for key, value in echo.facts.items():
            finding.facts.setdefault(key, value)
        for technique, label in echo.techniques.items():
            finding.techniques[technique] = finding.techniques.get(technique) or label
        if echo.detections:
            finding.detections[echo.source] = echo.detections
    # Campaign reports name the malware that used an abusable file. That is not the file's own family.
    if finding.rating not in ("clean", "unknown") and "abusable" not in finding.flags:
        weights = {name: source.weight for name, source in sources.items()}
        finding.families = consensus(echoes, weights, book, str(finding.facts.get("file_type", "")))

    # Aggregators tag samples with families they merely resemble. Drop those that lost the vote.
    agreed = {f.name for f in finding.families}
    finding.tags = [
        t
        for t in _ranked(by_trust, "tags", 60)
        if not (key := book.find(t)) or book.describe(key).get("name") in agreed
    ][:20]
    finding.names = _ranked(by_trust, "names", 15)
    finding.actors = [a for a in _ranked(by_trust, "actors", 30) if book.is_actor(a)][:8]
    finding.yara = _ranked(by_trust, "yara", 25)
    finding.cves = (cves or CveBook(None, {})).rank(_ranked(by_trust, "cves", 25))[:12]
    finding.engines = {vendor: name for echo in reversed(by_trust) for vendor, name in echo.engines.items()}
    finding.reports = list({r["link"]: r for echo in by_trust for r in echo.reports}.values())[:8]
    seen = set()
    for item in sorted((n for e in by_trust for n in e.network), key=lambda n: LINKS.index(n["kind"])):
        if item["value"] not in seen and item["value"] != finding.query:
            seen.add(item["value"])
            finding.network.append(item)
    finding.network = finding.network[:40]

    today = datetime.now(UTC).strftime("%Y-%m-%d")
    finding.first_seen = min((e.first_seen for e in by_trust if "1990" < e.first_seen <= today), default="")
    finding.last_seen = max((e.last_seen for e in by_trust if "1990" < e.last_seen <= today), default="")
    finding.summary = _summary(finding, echoes)
    finding.leads = _leads(finding, echoes)
    finding.pivots = _pivots(finding)
    return finding
