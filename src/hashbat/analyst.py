"""The file card: what every source found about one file, each claim next to the source that made it.

Three levels: `line` for bulk triage, `card` for an analyst (about a dozen lines, only those with data),
and `card(verbose=True)` for everything, campaign context from pulses included.

Pulses describe campaigns, not files. So nothing a pulse says (ATT&CK, actors, CVEs, report titles) is
shown as a fact about the file here, and a family that only pulses name is marked weak.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from rich.console import Console
from rich.style import Style
from rich.text import Text

from .dates import age
from .models import BENIGN, CONTEXT, HIT, MALICIOUS, MISS, NEUTRAL, SUSPICIOUS, Echo, Family, Finding
from .palette import AMBER, BAND, GREEN, RED, STANCE
from .render import (
    COLLECTIONS,
    KIND,
    URL_LIMIT,
    _campaign_context,
    _cve,
    _failures,
    _result,
    _tags,
    alert,
    clean,
    defang,
    field,
    size,
    url,
    write,
)
from .verdict import commands

# How many of each the default card shows. The verbose card shows them all.
SHOWN = {"families": 3, "av": 5, "names": 5, "signals": 3, "yara": 6, "network": 5, "links": 4}
AGAINST = (MALICIOUS, SUSPICIOUS)


def src(sources: Iterable[str]) -> Text:
    """The sources behind a value, such as '[otx, filescan]', dimmed so the value stands out."""
    names = list(dict.fromkeys(sources))
    return Text(f" [{', '.join(names)}]" if names else "", style="dim")


def _more(count: int, limit: int | None) -> Text:
    return Text(f" +{count - limit} more", style="dim") if limit is not None and count > limit else Text()


def _cut(values: list[Any], limit: int | None) -> list[Any]:
    return values if limit is None else values[:limit]


def _line(console: Console, *pairs: tuple[str, Text | str | None]) -> None:
    parts = [field(key, value) for key, value in pairs if value]
    if parts:
        write(console, *parts)


def _asked(finding: Finding) -> list[Echo]:
    return [e for e in finding.echoes if e.state in (HIT, MISS) and e.source not in CONTEXT]


def agreement(finding: Finding) -> tuple[int, int, str]:
    """(sources that agree with the rating, sources that answered, how confident that makes it)."""
    asked = _asked(finding)
    side = (BENIGN,) if finding.rating == "clean" else AGAINST
    agree = sum(e.state == HIT and e.stance in side for e in asked)
    level = "high" if agree >= 3 else "medium" if agree == 2 else "low" if agree else ""
    return agree, len(asked), level


def bar(console: Console, finding: Finding, number: int, total: int) -> None:
    score = "" if finding.rating == "unknown" else f"  {finding.score}"
    agree, asked, level = agreement(finding)
    head = f" {number} / {total} > {finding.rating.capitalize()}{score}"
    words = f"{agree} of {asked} sources" + (f", {level} confidence" if level else "")
    text = f"{head}  ({words})" if asked else head
    if len(text) > console.width:  # narrow terminal: the same facts, shorter
        text = f"{head}  ({agree}/{asked}{', ' + level if level else ''})" if asked else head
    if console.is_terminal:
        text = text.ljust(console.width)
    console.print(Text(text, style=BAND[finding.rating], no_wrap=True, overflow="crop"))


def _hashes(console: Console, finding: Finding) -> None:
    held = finding.origins.get("hashes", {})
    stated = finding.origins.get("facts", {})
    weight = finding.facts.get("size")
    shown = Text()
    if weight:
        number = f"{int(weight):,} bytes" if str(weight).isdigit() else clean(weight)
        human = size(weight)
        shown = Text(number + (f" ({human})" if human and "bytes" not in human else "")).append_text(
            src(stated.get("size", []))
        )
    _line(console, ("HASH", Text(finding.query)), ("SIZE", shown))
    others = [
        (k, finding.hashes[k])
        for k in ("sha256", "sha1", "md5")
        if finding.hashes.get(k, finding.query) != finding.query
    ]
    if others:
        parts = [field(kind.upper(), value) for kind, value in others]
        parts[-1].append_text(src(s for kind, _ in others for s in held.get(kind, [])))
        write(console, *parts)


def _family_text(family: Family) -> Text:
    text = Text(clean(family.name, 60), style="bold")
    if family.members:
        text.append(f" ({', '.join(clean(m, 40) for m in family.members)})")
    if family.kind == "tool":
        text.append(" tool", style="dim")
    votes = [f"{source} x{count}" if count > 1 else source for source, count in family.mentions.items()]
    text.append_text(src(votes or family.sources))
    if family.weak:
        text.append(" weak", style=AMBER)
    return text


def _families(console: Console, finding: Finding, verbose: bool) -> None:
    limit = None if verbose else SHOWN["families"]
    shown = _cut(finding.families, limit)
    if shown:
        text = Text("  also: ").join(
            [_family_text(shown[0]), *([Text(", ").join(_family_text(f) for f in shown[1:])] if shown[1:] else [])]
        )
        _line(console, ("FAMILY", text.append_text(_more(len(finding.families), limit))))
    # Only the leading family's own description: a runner-up's would read as if it were about this file.
    described = finding.families[0] if finding.families and finding.families[0].description else None
    if described:
        first = re.split(r"(?<=[.!?])\s", clean(described.description, 600), maxsplit=1)[0]
        about = Text(clean(first, 400 if verbose else 160)).append_text(src(["malpedia"]))
        _line(console, ("ABOUT", about))
    # A technique a pulse names is campaign context: shown by default only if a source said it about the file.
    techniques = [f for f in finding.others if f.kind == "technique" and (verbose or not f.weak)]
    if techniques:
        text = Text(", ").join(
            Text(clean(f.name, 60)).append_text(src([*f.sources, *(["pulse"] if f.weak else [])])) for f in techniques
        )
        _line(console, ("TECHNIQUE", text))
    if verbose and (unplaced := [f for f in finding.others if f.kind == "unknown"]):
        text = Text(", ").join(Text(clean(f.name, 60)).append_text(src([*f.sources, "pulse"])) for f in unplaced)
        _line(console, ("ALSO NAMED", text.append(" (no list knows these names)", style="dim")))


def _av(console: Console, finding: Finding, verbose: bool) -> None:
    """What the antivirus engines call the file, grouped by the source that reported them."""
    limit = None if verbose else SHOWN["av"]
    groups: dict[str, list[str]] = {}
    for echo in _by_points(finding):
        for vendor, name in echo.engines.items():
            groups.setdefault(echo.source, []).append(f"{clean(vendor, 40)}: {clean(name, 80)}")
    if not groups:  # raw labels without a vendor, such as a sandbox's family label
        for label in finding.labels:
            for source in finding.origins.get("labels", {}).get(label, [])[:1]:
                groups.setdefault(source, []).append(clean(label, 80))
    total = sum(len(v) for v in groups.values())
    parts, left = [], total if limit is None else limit
    for source, names in groups.items():
        if left <= 0:
            break
        parts.append(Text(" / ".join(names[:left])).append_text(src([source])))
        left -= len(names[:left])
    if parts:
        _line(console, ("AV", Text("  ").join(parts).append_text(_more(total, limit))))


def _about(console: Console, finding: Finding, verbose: bool) -> None:
    facts, stated = finding.facts, finding.origins.get("facts", {})
    own = {v.lower() for v in finding.hashes.values()}
    names = [n for n in finding.names if n.lower() not in own]  # a sample saved under its own hash says nothing
    limit = None if verbose else SHOWN["names"]
    namers = [s for n in _cut(names, limit) for s in finding.origins.get("names", {}).get(n, [])]
    kind = Text(clean(facts.get("file_type", ""), 80)).append_text(src(stated.get("file_type", [])))
    filenames = Text(", ".join(clean(n, 90) for n in _cut(names, limit))).append_text(_more(len(names), limit))
    _line(
        console,
        ("TYPE", kind if facts.get("file_type") else None),
        ("FILENAMES", filenames.append_text(src(namers)) if names else None),
    )

    def fact(key: str, style: str = "") -> Text | None:
        if not facts.get(key):
            return None
        return Text(clean(facts[key], 120), style=style).append_text(src(stated.get(key, [])))

    flags = set(finding.flags)
    signer = RED if {"revoked-cert", "bad-signature", "expired-cert"} & flags else GREEN if "signed" in flags else ""
    _line(
        console,
        ("IMPHASH", fact("imphash")),
        ("SIGNER", fact("signer", signer)),
        ("COMPILED", fact("compiled")),
        ("ORIGNAME", fact("original_name")),
        ("PACKER", fact("packer")),
    )


def _rates(finding: Finding) -> Text:
    """Each source's antivirus tally, such as '3/16 [filescan]  13% [cymru]'."""
    parts = []
    for echo in finding.echoes:
        if echo.state != HIT:
            continue
        if echo.detections:
            bad, total = echo.detections
            parts.append(Text(f"{bad}/{total}").append_text(src([echo.source])))
        elif "av_rate" in echo.facts:
            parts.append(Text(f"{echo.facts['av_rate']}%").append_text(src([echo.source])))
    return Text(", ").join(parts)


def _seen(console: Console, finding: Finding) -> None:
    held = finding.origins.get("seen", {})

    def when(key: str) -> Text | None:
        value = getattr(finding, key)
        if not value:
            return None
        ago = age(value)
        return Text(f"{value} ({ago})" if ago else clean(value, 40)).append_text(src(held.get(key, [])))

    asked = _asked(finding)
    knowers = [e.source for e in asked if e.state == HIT]
    known = Text(f"{len(knowers)}/{len(asked)}").append_text(src(knowers)) if asked else None
    _line(
        console,
        ("FIRST_SEEN", when("first_seen")),
        ("LAST_SEEN", when("last_seen")),
        ("KNOWN_BY", known),
        ("AV", _rates(finding) or None),
    )


def _by_points(finding: Finding) -> list[Echo]:
    points = {r.source: abs(r.points) for r in finding.reasons}
    heard = [e for e in finding.echoes if e.state == HIT]
    return sorted(heard, key=lambda e: -points.get(e.source, 0))


def _detections(console: Console, finding: Finding, verbose: bool) -> None:
    """One line per source that took a side: its verdict, what it found, and where to read more."""
    limit = None if verbose else SHOWN["signals"]
    for echo in _by_points(finding):
        if echo.stance == NEUTRAL and not verbose:
            continue
        if echo.source in CONTEXT and echo.stance == NEUTRAL:
            continue
        line = Text(f"{echo.source}: ", style="bold")
        headline = clean(echo.headline, 160)
        if echo.stance != NEUTRAL and echo.stance not in headline.lower():
            line.append(echo.stance + ", " * bool(headline), style=STANCE[echo.stance])
        if echo.pulses:
            ignored = sum(p["link"] in finding.ignored for p in echo.pulses)
            headline += f" ({ignored} ignored as bulk or off-topic)" if ignored else ""
        line.append(headline, style=STANCE[echo.stance] if echo.stance != NEUTRAL else "")
        if echo.signals:
            line.append("; found: ").append("; ".join(clean(s, 120) for s in _cut(echo.signals, limit)))
            line.append_text(_more(len(echo.signals), limit))
        if echo.link:
            line.append("  ").append_text(url(echo.link))
        _line(console, ("DETECTION", line))


def _yara(console: Console, finding: Finding, verbose: bool) -> None:
    limit = None if verbose else SHOWN["yara"]
    by_source: dict[str, list[str]] = {}
    for rule in finding.yara:
        for source in finding.origins.get("yara", {}).get(rule, [])[:1]:
            by_source.setdefault(source, []).append(rule)
    parts = [
        Text(", ".join(clean(r, 80) for r in _cut(rules, limit)))
        .append_text(_more(len(rules), limit))
        .append_text(src([source]))
        for source, rules in by_source.items()
    ]
    if parts:
        _line(console, ("YARA", Text("  ").join(parts)))


def _network(console: Console, finding: Finding, verbose: bool) -> None:
    limit = None if verbose else SHOWN["network"]
    items = [n for n in finding.network if n["kind"] != "sample"]
    held = finding.origins.get("network", {})
    parts = [
        Text(f"{KIND[n['kind']]} ", style=RED if n["kind"] == "c2" else "dim")
        .append(clean(defang(n["value"]), URL_LIMIT))
        .append_text(src(held.get(n["value"], [])))
        for n in _cut(items, limit)
    ]
    if parts:
        _line(console, ("NETWORK", Text(", ").join(parts).append_text(_more(len(items), limit))))


def _result_line(console: Console, finding: Finding, verbose: bool) -> None:
    tags = _tags(finding, None if verbose else 8)
    if tags:
        taggers = {s for sources in finding.origins.get("tags", {}).values() for s in sources}
        flaggers = {e.source for e in finding.echoes if e.state == HIT and e.flags}
        tags.append_text(src(sorted(taggers | flaggers)))
    _line(console, ("RESULT", _result(finding)), ("TAGS", tags))


def _links(console: Console, finding: Finding, verbose: bool) -> None:
    """Pages to open by hand. Each is a hyperlink in terminals that support it."""
    pages = list(finding.pivots.values())
    shown = _cut(pages, None if verbose else SHOWN["links"])
    if shown:
        _line(console, ("LINKS", Text("  ").join(url(page) for page in shown)))


def _next(console: Console, finding: Finding) -> None:
    for command, sources in commands(finding).items():
        text = Text(command, style="bold")
        if sources:
            text.append("  from", style="dim").append_text(src(sources))
        _line(console, ("NEXT", text))


def _notable(console: Console, finding: Finding) -> None:
    if "hollow" in finding.flags:
        alert(console, finding.summary)
    if finding.change:
        alert(console, f"Changed: {clean(finding.change)}", style="bold")
    flagged = {flag: [e.source for e in finding.echoes if flag in e.flags] for flag in finding.flags}
    for flag, text in (
        ("revoked-cert", "Signed with a revoked certificate"),
        ("bad-signature", "The signature does not verify"),
        ("byovd", "Legitimate driver that attackers load to reach the kernel. Find out why it is on the machine"),
        ("bad-bootloader", "Revoked or malicious bootloader. Check that the Secure Boot revocation list is current"),
        ("contested", "Trusted lists also vouch for this, so check for a false positive"),
        ("live-delivery", "A download link for this is still online"),
    ):
        if flag in flagged:
            alert(console, f"{text} [{', '.join(flagged[flag]) or 'scoring'}]")
    # Only CVEs a source ties to the file itself. One a pulse mentions is campaign context, shown with -v.
    own = {c for e in finding.echoes if e.state == HIT and not e.pulses for c in e.cves}
    for cve in finding.cves:
        if cve["id"] in own and cve["exploited"]:
            line = Text("[!] ", style="bold").append_text(_cve(cve))
            console.print(line, soft_wrap=True)
    for echo in finding.echoes:
        if echo.state != HIT:
            continue
        if echo.pulses:
            count = len(echo.pulses)
            said = f"{count}{'+' * (count >= 50)} {echo.source.upper()} pulse{'s' * (count != 1)}"
            alert(console, f"{said} mention{'s' * (count == 1)} this hash (campaign context, see -v) [{echo.source}]")
        elif echo.source in COLLECTIONS and echo.link:
            alert(console, f"Sample downloadable on {COLLECTIONS[echo.source]} [{echo.source}]", echo.link)


def _detail(console: Console, finding: Finding) -> None:
    """The verbose card's extras: what did not earn a line of its own by default."""
    facts, stated = finding.facts, finding.origins.get("facts", {})
    console.print(Text("\nDETAIL", style="bold"))
    _line(console, ("SUMMARY", finding.summary))
    for family in finding.families[:1]:
        if family.aliases:
            _line(
                console,
                ("ALIASES", Text(", ".join(clean(a, 40) for a in family.aliases)).append_text(src(["malpedia"]))),
            )
    for keys in (
        ("product", "company", "description", "compiler"),
        ("ssdeep", "tlsh", "vhash"),
        ("mutexes", "processes", "packages", "known_set"),
    ):
        _line(
            console,
            *(
                (
                    key.upper(),
                    Text(clean(facts[key], 200)).append_text(src(stated.get(key, []))) if facts.get(key) else None,
                )
                for key in keys
            ),
        )
    # ATT&CK that a source found by analysing the file. What pulses say is in the campaign context below.
    observed = {t: n for e in finding.echoes if e.state == HIT and not e.pulses for t, n in e.techniques.items()}
    if observed:
        who = [e.source for e in finding.echoes if e.state == HIT and not e.pulses and e.techniques]
        text = Text(", ".join(f"{t} {clean(n, 50)}".strip() for t, n in observed.items())).append_text(src(who))
        _line(console, ("ATT&CK", text))
    for address in finding.urls:
        _line(
            console, ("URL", Text(defang(address)).append_text(src(finding.origins.get("urls", {}).get(address, []))))
        )
    for lead in finding.leads:
        if not lead.startswith("hashbat "):
            _line(console, ("ADVICE", lead))


def card(console: Console, finding: Finding, number: int, total: int, *, verbose: bool = False) -> None:
    bar(console, finding, number, total)
    _hashes(console, finding)
    _families(console, finding, verbose)
    _av(console, finding, verbose)
    _about(console, finding, verbose)
    _seen(console, finding)
    _detections(console, finding, verbose)
    _yara(console, finding, verbose)
    _network(console, finding, verbose)
    _result_line(console, finding, verbose)
    _links(console, finding, verbose)
    _next(console, finding)
    _notable(console, finding)
    _failures(console, finding)
    if verbose:
        _detail(console, finding)
        _campaign(console, finding)
    console.print()


def _campaign(console: Console, finding: Finding) -> None:
    """Campaign context from pulses, minus the techniques a source observed in the file itself."""
    observed = {t for e in finding.echoes if e.state == HIT and not e.pulses for t in e.techniques}
    held = {t: n for t, n in finding.techniques.items() if t not in observed}
    original = finding.techniques
    finding.techniques = held
    try:
        _campaign_context(console, finding)
    finally:
        finding.techniques = original


# --- one line per indicator -------------------------------------------------------------------------------

_TYPES = (
    (r"format=(\w+)", None), (r"PE32\+", "pe64"), (r"PE32", "pe32"), (r"x-dosexec|msdownload", "pe"), (r"ELF", "elf"),
    (r"Mach-O", "macho"), (r"pdf", "pdf"), (r"zip", "zip"), (r"msword|officedocument|ms-excel", "office"),
    (r"javascript", "js"), (r"x-sh|shellscript", "sh"), (r"text/html", "html"),
)  # fmt: skip


def short_type(facts: dict[str, Any]) -> str:
    """'pe64' for 'application/x-msdownload; format=pe64', and so on."""
    text = str(facts.get("file_type") or "")
    for pattern, name in _TYPES:
        if match := re.search(pattern, text, re.I):
            return name or match[1].lower()
    return clean(facts.get("short_type") or text.split(";")[0].split("/")[-1].split(" ")[0], 12).lower()


def short_hash(value: str) -> str:
    return f"{value[:8]}…{value[-5:]}" if len(value) > 16 else value


def line(console: Console, finding: Finding) -> None:
    """'MALICIOUS 76  304c5285…91dd1  Metasploit  pe64  2/7 sources  first 2026-12-10'. Full hashes are in --json."""
    agree, asked, _ = agreement(finding)
    style = STANCE.get({"malicious": MALICIOUS, "suspicious": SUSPICIOUS, "clean": BENIGN}.get(finding.rating, ""), "")
    text = Text(f"{finding.rating.upper()} {finding.score}", style=Style.parse(f"bold {style}".strip()))
    shown = short_hash(finding.query) if finding.kind == "file" else clean(defang(finding.query), 80)
    parts = [shown]
    if finding.families:
        lead = finding.families[0]
        parts.append(clean(lead.name, 40) + (" (weak)" if lead.weak else ""))
    if finding.kind == "file" and (kind := short_type(finding.facts)):
        parts.append(kind)
    if asked:
        parts.append(f"{agree}/{asked} sources")
    if finding.first_seen:
        parts.append(f"first {clean(finding.first_seen, 20)}")
    console.print(text.append("  " + "  ".join(parts), style="default"), soft_wrap=True)
