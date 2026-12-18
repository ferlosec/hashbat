"""Terminal output.

Everything that came from the network goes through `clean` and into rich Text
objects, never markup strings, so a hostile filename cannot move the cursor or
restyle the report.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from typing import Any

from rich.console import Console
from rich.style import Style
from rich.table import Table
from rich.text import Text

from .correlate import Cluster
from .dates import age
from .models import CONTEXT, ERROR, HIT, MISS, NEUTRAL, SKIPPED, Echo, Finding
from .palette import ACCENT, AMBER, BAND, DUSK, GREEN, GREY, PURPLE, RED, STANCE, TAG
from .sources.base import BAD_KEY, KEY_REJECTED, NO_KEY, Source

FLAGS = {
    "signed": "signed",
    "revoked-cert": "REVOKED CERT",
    "bad-signature": "BAD SIGNATURE",
    "byovd": "BYOVD DRIVER",
    "abusable": "legitimate but abusable",
    "bad-bootloader": "BAD BOOTLOADER",
    "contested": "CONTESTED",
    "live-delivery": "LIVE DELIVERY URL",
    "known-software": "known software",
    "hollow": "identifies nothing",
    "expired-cert": "expired cert",
    "vendor-trusted": "trusted vendor file",
    "c2-server": "C2 SERVER",
    "tor-exit": "Tor exit",
    "new-domain": "NEW DOMAIN",
    "scanner": "scanner",
    "known-service": "known service",
    "popular": "popular site",
    "drop-listed": "DROP-LISTED",
}
KIND = {
    "c2": "C2", "delivery": "delivery", "contacted": "contacted", "resolves": "address", "hosts": "host name",
    "sample": "sample",
    "served": "served on",
    "embedded": "in file",
}  # fmt: skip


URL_LIMIT = 4000  # indicators are shown whole, and this only stops absurd input


def clean(value: Any, limit: int = 300) -> str:
    """One printable line: no control, bidi or zero-width characters."""
    text = "".join(
        " " if c in "\r\n\t" else c
        for c in str(value)[: limit * 2]
        if c in "\r\n\t" or unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Co", "Cn")
    )
    return text if len(text) <= limit else text[: limit - 1] + "…"


def defang(value: str) -> str:
    """Make an indicator safe to paste into chat or a ticket."""
    text = value.replace("http", "hxxp", 1) if value.lower().startswith("http") else value
    scheme, mark, rest = text.partition("://")
    host, slash, path = (rest if mark else text).partition("/")
    return f"{scheme}{mark}" * bool(mark) + host.replace(".", "[.]") + slash + path


def size(value: Any) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return clean(value)
    for unit in ("bytes", "KB", "MB", "GB"):
        if number < 1024 or unit == "GB":
            return f"{number:.0f} {unit}" if unit == "bytes" else f"{number:.1f} {unit}"
        number /= 1024
    return ""


def shown_name(finding: Finding) -> str:
    return finding.query if finding.kind == "file" else clean(defang(finding.query), URL_LIMIT)


def _cve(cve: dict[str, Any]) -> Text:
    text = Text(cve["id"])
    if cve["exploited"]:
        text.append(" exploited" + (" by ransomware" if cve["ransomware"] else ""), style=RED)
        text.append(" [CISA KEV]", style="dim")
    elif (cve["epss"] or 0) >= 0.1:
        text.append(f" {cve['epss']:.0%} likely to be exploited", style=AMBER).append(" [EPSS]", style="dim")
    return text.append(f"  from {cve['origin']}", style="dim")


def via(*sources: Iterable[str]) -> str:
    """The sources behind a row, such as '[otx, filescan]'."""
    names = list(dict.fromkeys(name for group in sources for name in group))
    return f"[{', '.join(names)}]" if names else ""


def basis(finding: Finding, field: str, values: Iterable[str]) -> str:
    held = finding.origins.get(field, {})
    return via(*(held.get(v, []) for v in values))


CHIP = f"bold white on {DUSK}"
PLAIN_TAG = f"white on {GREY}"
FLAG_TAGS = {
    "signed": ("SIGNED", "good"),
    "revoked-cert": ("REVOKED", "bad"),
    "bad-signature": ("BAD SIGNATURE", "bad"),
    "expired-cert": ("EXPIRED CERT", "odd"),
    "byovd": ("BYOVD", "bad"),
    "bad-bootloader": ("BAD BOOTLOADER", "bad"),
    "c2-server": ("C2 SERVER", "bad"),
    "drop-listed": ("DROP-LISTED", "bad"),
    "tor-exit": ("TOR EXIT", "odd"),
    "new-domain": ("NEW DOMAIN", "odd"),
    "known-software": ("KNOWN SOFTWARE", "good"),
    "vendor-trusted": ("TRUSTED VENDOR", "good"),
    "known-service": ("KNOWN SERVICE", "good"),
    "popular": ("POPULAR", "good"),
    "scanner": ("SCANNER", ""),
}
PACKERS = {"upx": "UPX", "packed": "PACKED", "packer": "PACKED", "macro": "MACROS", "macros": "MACROS"}
COLLECTIONS = {"malshare": "MalShare", "malwarebazaar": "MalwareBazaar", "mwdb": "MWDB"}


def write(console: Console, *parts: Text) -> None:
    """Print one line. The terminal wraps it, so whatever it holds still copies as one piece."""
    console.print(Text("  ").join(parts), soft_wrap=True)


def field(key: str, value: Any) -> Text:
    """'KEY: value' with the key as a coloured chip."""
    text = Text().append(f"{key}:", style=CHIP).append(" ")
    return text.append_text(value) if isinstance(value, Text) else text.append(clean(value, URL_LIMIT))


def fields(console: Console, *pairs: tuple[str, Any]) -> None:
    """One line of fields, without those that have no value."""
    parts = [field(key, value) for key, value in pairs if value]
    if parts:
        write(console, *parts)


def url(value: str) -> Text:
    """A web page to open, as a link where the terminal supports it."""
    address = clean(value, URL_LIMIT)
    return Text(address, style=Style(color=PURPLE, link=address) if address.startswith("https://") else "")


def alert(console: Console, text: str, link: str = "", style: str = "") -> None:
    line = Text("[!] ", style=ACCENT).append(clean(text, URL_LIMIT), style=style or "default")
    console.print(line.append(": ").append_text(url(link)) if link else line, soft_wrap=True)


def by(sources: Iterable[str]) -> str:
    """The sources behind a value, such as '(otx, filescan)'."""
    names = ", ".join(dict.fromkeys(sources))
    return f"({names})" if names else ""


def backers(finding: Finding, kind: str, values: Iterable[str]) -> str:
    held = finding.origins.get(kind, {})
    return by(source for value in values for source in held.get(value, []))


def _some(values: list[str], limit: int, width: int = 90) -> str:
    more = f" +{len(values) - limit} more" if len(values) > limit else ""
    return ", ".join(clean(v, width) for v in values[:limit]) + more


def _bar(console: Console, finding: Finding, number: int, total: int) -> None:
    score = "" if finding.rating == "unknown" else f"  {finding.score}"
    text = f" {number} / {total} > {finding.rating.capitalize()}{score}"
    if console.is_terminal:
        text = text.ljust(console.width)
    console.print(Text(text, style=BAND[finding.rating], no_wrap=True, overflow="crop"))


def _family(finding: Finding) -> str:
    named = [f"{clean(f.name, 60)} {by(f.sources)}" for f in finding.families]
    return ", conflicting: ".join(filter(None, [*named[:1], ", ".join(named[1:])]))


def _labels(finding: Finding) -> str:
    shown = finding.labels[:3]
    return f"{', '.join(clean(v, 80) for v in shown)} {backers(finding, 'labels', shown)}" if shown else ""


def _detection(finding: Finding, limit: int | None) -> str:
    """What each source holds about the indicator itself. Pulses are no such evidence."""
    points = {r.source: abs(r.points) for r in finding.reasons}
    heard = [e for e in finding.echoes if e.state == HIT and not e.pulses]
    telling = [e for e in heard if e.stance != NEUTRAL] or [e for e in heard if e.source not in CONTEXT]
    telling.sort(key=lambda e: -points.get(e.source, 0))
    items = []
    for echo in telling[:limit]:
        text = f"{echo.detections[0]}/{echo.detections[1]} AV" if echo.detections else echo.evidence or echo.headline
        items.append(f"{clean(text, 70)} ({echo.source})")
    if len(telling) > len(items):
        items.append(f"+{len(telling) - len(items)} more")
    return "  ".join(items)


def _tags(finding: Finding, limit: int | None) -> Text | None:
    """Chips, telling ones first. A CVE counts only if a source ties it to the file, not if a pulse mentions it."""
    chips: dict[str, str] = {}
    facts = finding.facts
    for flag in finding.flags:
        if flag in FLAG_TAGS:
            name, tone = FLAG_TAGS[flag]
            chips[name] = tone
    if {"signed", "vendor-trusted"} & set(finding.flags) and "microsoft" in str(facts.get("signer", "")).lower():
        chips["MSSOFT"] = "good"
    if facts.get("packer"):
        chips["UPX" if "upx" in str(facts["packer"]).lower() else "PACKED"] = "odd"
    plain = {}
    for tag in [*finding.tags, *(c for e in finding.echoes if e.state == HIT for c in e.cves)]:
        name = clean(tag, 40).upper()
        if re.fullmatch(r"CVE[-_]\d{4}[-_]\d+", name):
            chips[name.replace("_", "-")] = "bad"
        elif "exploit" in tag.lower():
            chips["EXPLOIT"] = "bad"
        elif "revoked" in tag.lower():
            chips["REVOKED"] = "bad"
        elif tag.lower() in PACKERS:
            chips[PACKERS[tag.lower()]] = "odd"
        else:
            plain[name] = ""
    shown = list((chips | {k: v for k, v in plain.items() if k not in chips}).items())
    if not shown:
        return None
    text = Text(" ").join(Text(f" {name} ", style=TAG.get(tone, PLAIN_TAG)) for name, tone in shown[:limit])
    if limit and len(shown) > limit:
        text.append(f" +{len(shown) - limit} more", style="dim")
    return text


def _result(finding: Finding) -> Text:
    text = Text(f"{finding.score} {finding.rating.upper()}", style="bold")
    for reason in finding.reasons:
        if reason.points:
            text.append("  " if "[" not in text.plain else " ")
            text.append(f"[{reason.source} {reason.points:+d}]", style=STANCE[reason.stance])
    return text


def _identity(console: Console, finding: Finding) -> None:
    others = []
    if finding.kind == "file":
        others = [(k.upper(), finding.hashes.get(k)) for k in ("sha256", "sha1", "md5")]
        others = [(k, v) for k, v in others if v != finding.query]
    key = "HASH" if finding.kind == "file" else finding.kind.upper()
    fields(console, (key, Text(shown_name(finding))), *others, ("COMMENT", clean(finding.comment, 120)))


def _about(console: Console, finding: Finding, names: int) -> None:
    """The file's type, size and names, or a host's network and registration."""
    facts = finding.facts
    if finding.kind == "file":
        fields(
            console,
            ("TYPE", clean(facts.get("file_type", ""), 80)),
            ("SIZE", f"{facts['size']} bytes" if facts.get("size") else ""),
            ("FILENAMES", _some(finding.names, names)),
        )
        return
    network = [f"AS{facts['asn']}" if facts.get("asn") else "", *(facts.get(k) for k in ("as_name", "country"))]
    fields(
        console,
        ("NETWORK", clean(" ".join(str(part) for part in network if part), 120)),
        ("REGISTERED", facts.get("created")),
        ("REGISTRAR", clean(facts.get("registrar", ""), 60)),
        ("PORTS", clean(facts.get("ports", ""), 80)),
        ("REVERSE", clean(facts.get("reverse_dns", ""), 80)),
        ("PAGE", clean(facts.get("page_title", ""), 80)),
    )


def _times(console: Console, finding: Finding) -> None:
    ago = age(finding.first_seen)
    asked = [e for e in finding.echoes if e.state in (HIT, MISS) and e.source not in CONTEXT]
    hits = sum(e.state == HIT for e in asked)
    fields(
        console,
        ("FIRST_SEEN", f"{finding.first_seen} ({ago})" if ago else finding.first_seen),
        ("LAST_SEEN", finding.last_seen),
        ("KNOWN_BY", f"{hits}/{len(asked)}" if asked else ""),
    )


def _alerts(console: Console, finding: Finding) -> None:
    noun = {"file": "hash", "ip": "address", "domain": "domain", "url": "URL"}[finding.kind]
    if "hollow" in finding.flags:
        alert(console, finding.summary)
    if finding.change:
        alert(console, f"Changed: {clean(finding.change)}", style="bold")
    if "abusable" in finding.flags:
        what = (
            "driver that attackers load to reach the kernel" if "byovd" in finding.flags else "but revoked bootloader"
        )
        alert(console, f"Legitimate {what}. Find out why it is on the machine")
    if "contested" in finding.flags:
        alert(console, "Trusted lists also vouch for this, so check for a false positive")
    if "live-delivery" in finding.flags:
        alert(console, "A download link for this is still online")
    if c2 := [item["value"] for item in finding.network if item["kind"] == "c2"]:
        shown = ", ".join(clean(defang(v), URL_LIMIT) for v in c2[:3])
        more = f" +{len(c2) - 3} more" if len(c2) > 3 else ""
        alert(console, f"C2: {shown}{more} {backers(finding, 'network', c2[:3])}")
    for label, key in (("Ping", "ping"), ("Saved as", "saved_as")):
        if finding.facts.get(key):
            alert(console, f"{label}: {finding.facts[key]}")
    for echo in finding.echoes:
        if echo.state != HIT:
            continue
        # Asked by MD5, a source links to the MD5. The page for the SHA-256 is the one to keep.
        link = echo.link.replace(finding.query, finding.hashes.get("sha256", finding.query))
        if echo.pulses:
            count = len(echo.pulses)
            said = f"{count}{'+' * (count >= 50)} {echo.source.upper()} pulse{'s' * (count != 1)}"
            alert(console, f"{said} mention{'s' * (count == 1)} this {noun}", link)
        elif echo.source in COLLECTIONS and finding.kind == "file" and echo.link:
            alert(console, f"Sample on {COLLECTIONS[echo.source]}", echo.link)


def _failures(console: Console, finding: Finding) -> None:
    failed: dict[str, list[str]] = {}
    for echo in finding.echoes:
        if echo.state == ERROR:
            failed.setdefault(clean(echo.advice or echo.headline, 160), []).append(echo.source)
    if failed:
        text = "; ".join(f"{', '.join(names)}: {advice}" for advice, names in failed.items())
        console.print(Text(f"[x] {text}", style="dim"), soft_wrap=True)


def card(console: Console, finding: Finding, number: int, total: int, *, verbose: bool = False) -> None:
    """One indicator, in a few lines. Only lines that have something to say are printed."""
    if finding.kind == "file":
        analyst.card(console, finding, number, total, verbose=verbose)
        return
    _bar(console, finding, number, total)
    _identity(console, finding)
    fields(console, ("FAMILY", _family(finding)), ("AV", _labels(finding)))
    _about(console, finding, 15 if verbose else 5)
    _times(console, finding)
    fields(console, ("DETECTION", _detection(finding, None if verbose else 4)))
    fields(console, ("RESULT", _result(finding)), ("TAGS", _tags(finding, None if verbose else 8)))
    _alerts(console, finding)
    _failures(console, finding)
    if verbose:
        _file_detail(console, finding)
        _campaign_context(console, finding)
    console.print()


def line(console: Console, finding: Finding) -> None:
    """The whole verdict on one line, for triage in bulk."""
    analyst.line(console, finding)


def _file_detail(console: Console, finding: Finding) -> None:
    facts = finding.facts
    product = [clean(facts[k], 120) for k in ("product", "description", "company", "copyright") if facts.get(k)]
    console.print(Text("\nDETAIL", style="bold"))
    fields(console, ("SUMMARY", finding.summary))
    for family in finding.families[:1]:
        fields(console, ("ALIASES", f"{_some(family.aliases, 8, 40)} (malpedia)" if family.aliases else ""))
        fields(console, ("ABOUT", clean(family.description, 400)))
    fields(
        console, ("PRODUCT", ", ".join(product)), ("SIGNER", facts.get("signer")), ("COMPILED", facts.get("compiled"))
    )
    fields(console, *((k.upper(), facts.get(k)) for k in ("imphash", "ssdeep", "tlsh", "vhash")))
    fields(console, *((k.upper(), facts.get(k)) for k in ("prefix", "software", "expires", "abuse_contact")))
    fields(console, ("ENGINES", ", ".join(f"{clean(v, 30)}: {clean(n, 60)}" for v, n in finding.engines.items())))
    fields(console, ("YARA", _sourced(finding, "yara", finding.yara)))
    for address in finding.urls:
        fields(console, ("URL", f"{defang(address)} {backers(finding, 'urls', [address])}"))
    for item in finding.network:
        value = item["value"] if item["kind"] == "sample" else defang(item["value"])
        said = backers(finding, "network", [item["value"]])
        fields(console, ("RELATED", f"{KIND[item['kind']]} {value} {said}"))
    for echo in finding.echoes:
        if echo.state == HIT and echo.link:
            fields(console, ("LINK", Text(f"{echo.source} ").append_text(url(echo.link))))
    for lead in finding.leads:
        fields(console, ("NEXT", lead))


def _sourced(finding: Finding, kind: str, values: list[str], shown: list[str] | None = None) -> str:
    return f"{_some(shown or values, 25)} {backers(finding, kind, values)}" if values else ""


def _campaign_context(console: Console, finding: Finding) -> None:
    console.print(Text("\nCAMPAIGN CONTEXT (from pulses, not file analysis)", style="bold"), soft_wrap=True)
    total = sum(len(e.pulses) for e in finding.echoes if e.state == HIT)
    if finding.ignored:
        bulk = sum(why.startswith("bulk") for why in finding.ignored.values())
        other = len(finding.ignored) - bulk
        why = [f"{bulk} bulk"] * bool(bulk) + [f"{other} about another family"] * bool(other)
        fields(console, ("IGNORED", f"{len(finding.ignored)} of {total} pulses ({', '.join(why)})"))
    for report in finding.reports:
        line = Text(f"{report['date']} ".lstrip()).append(f"{clean(report['title'])} ({report['source']}) ")
        fields(console, ("REPORT", line.append_text(url(report["link"]))))
    techniques = [f"{t} {n}".strip() for t, n in finding.techniques.items()]
    fields(console, ("ATT&CK", _sourced(finding, "techniques", list(finding.techniques), techniques)))
    for claim in finding.attribution:
        fields(console, ("ACTOR", f"{clean(claim['actor'], 60)}, not observed, {claim['basis']}"))
    for cve in finding.cves:
        fields(console, ("CVE", _cve(cve)))
    for remark in finding.context:
        fields(console, ("CONTEXT", remark))
    for reason in finding.reasons:
        points = f"{reason.points:+d} " if reason.points else ""
        fields(
            console, ("WHY", Text(points, style=STANCE[reason.stance]).append(f"{reason.source}: {clean(reason.text)}"))
        )
    if finding.echoes:
        fields(console, ("ECHOES", _echoes(finding.echoes)))


def _echoes(echoes: list[Echo]) -> Text:
    """Every source and how it answered."""
    words = {HIT: "knows it", MISS: "never seen", ERROR: "failed"}
    groups: dict[str, list[str]] = {}
    for echo in echoes:
        if echo.state == SKIPPED and echo.headline in (NO_KEY, BAD_KEY, KEY_REJECTED):
            word = echo.headline  # not asked for want of a key: never a failure
        else:
            word = words.get(echo.state, "not asked")
        groups.setdefault(word, []).append(echo.source)
    return Text("  ".join(f"{', '.join(names)} ({word})" for word, names in groups.items()))


def wrap_up(console: Console, findings: list[Finding], groups: list[Cluster], *, verbose: bool = False) -> None:
    """Batch summary: totals, then what the indicators share."""
    if len(findings) < 2:
        return
    counts = {rating: sum(f.rating == rating for f in findings) for rating in BAND}
    write(console, *(Text(f" {count} {rating} ", style=BAND[rating]) for rating, count in counts.items() if count))
    if not verbose:  # threat groups and CVEs can come from pulses, which are not evidence about a file
        groups = [g for g in groups if g.kind not in ("actor", "exploits")]
    for group in groups[:15]:
        members = ", ".join(defang(m)[:24] if "." in m else m[:12] for m in group.members[:6])
        more = "…" if len(group.members) > 6 else ""
        value = defang(group.value) if group.kind in KIND else group.value
        kind = KIND.get(group.kind, group.kind)
        alert(console, f"Shared {kind}: {value} in {len(group.members)}: {members}{more}")
    console.print()


def source_table(console: Console, sources: list[Source], results: dict[str, Echo] | None = None) -> None:
    table = Table(box=None, padding=(0, 2), header_style="dim")
    for heading in ("", "name", "what it adds", "status"):
        table.add_column(heading, no_wrap=heading == "name")
    for source in sources:
        if not source.ready:
            mark, status = Text("–", style="dim"), Text(source.trouble or f"needs key '{source.key_name}'", style="dim")
        elif results is None:
            extra = "ready" if source.key or not source.key_name else "ready, better with a key"
            mark, status = Text("●", style=GREEN), Text(extra)
        else:
            echo = results[source.name]
            good = echo.state != ERROR
            mark = Text("●" if good else "×", style=GREEN if good else RED)
            text = {HIT: "working", MISS: "reachable, test item not listed"}.get(echo.state, "")
            status = Text(clean(text or echo.headline))
        table.add_row(mark, source.name, Text(source.about, style="dim"), status)
    console.print(table)


from . import analyst  # noqa: E402  (it builds on the helpers above)
