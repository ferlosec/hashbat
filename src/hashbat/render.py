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

from rich.cells import cell_len
from rich.console import Console
from rich.table import Table
from rich.text import Text

from .correlate import Cluster
from .models import ERROR, HIT, MISS, Echo, Finding
from .sources.base import Source

BAND = {
    "malicious": "bold white on #c22f3d",
    "suspicious": "bold black on #f5b83d",
    "clean": "bold black on #52b788",
    "inconclusive": "bold black on #8fb8de",
    "unknown": "bold white on #4a5266",
}
STANCE = {"malicious": "#ff6b78", "suspicious": "#f5b83d", "benign": "#52b788", "neutral": "#8fb8de"}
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


def _joined(items: list[str], limit: int) -> Text:
    text = Text(", ".join(clean(i, 90) for i in items[:limit]))
    if len(items) > limit:
        text.append(f"  +{len(items) - limit} more", style="dim")
    return text


def shown_name(finding: Finding) -> str:
    return finding.query if finding.kind == "file" else clean(defang(finding.query), URL_LIMIT)


def _cve(cve: dict[str, Any]) -> Text:
    text = Text(cve["id"])
    if cve["exploited"]:
        text.append(" exploited" + (" by ransomware" if cve["ransomware"] else ""), style="#ff6b78")
        text.append(" [CISA KEV]", style="dim")
    elif (cve["epss"] or 0) >= 0.1:
        text.append(f" {cve['epss']:.0%} likely to be exploited", style="#f5b83d").append(" [EPSS]", style="dim")
    return text.append(f"  from {cve['origin']}", style="dim")


def echo_strip(echoes: list[Echo], width: int) -> Text:
    """Every source and its answer: filled = knows it, hollow = does not, x = failed. Breaks between sources only."""
    strip, used = Text(), 0
    for echo in echoes:
        mark, style = {HIT: ("●", STANCE[echo.stance]), MISS: ("○", "dim"), ERROR: ("×", STANCE["malicious"])}.get(
            echo.state, ("–", "dim")
        )
        size = len(echo.source) + 2
        if used and used + 2 + size > width:
            strip.append("\n")
            used = 0
        elif used:
            strip.append("  ")
            used += 2
        strip.append(mark, style=style).append(f" {echo.source}", style="" if echo.state == HIT else "dim")
        used += size
    return strip


def _lines(text: Text, width: int) -> list[Text]:
    """Break between words only. A word wider than the column gets a line to itself, whole."""
    out: list[Text] = []
    for part in text.split("\n"):
        breaks, used = [], 0
        for word in re.finditer(r"\s*\S+", part.plain):
            length = cell_len(word.group())
            if used and used + length > width:
                start = word.end() - len(word.group().lstrip())
                breaks.append(start)
                length, used = cell_len(part.plain[start : word.end()]), 0
            used += length
        out += part.divide(breaks)
    for line in out:
        line.rstrip()
    return out


LABEL = 10  # width of the label column


class Sheet:
    """Labelled rows that wrap between words and never inside one.

    A value too long for its column, such as a SHA-256 in a narrow window, goes
    on a line of its own from the left edge, with nothing inserted in it. The
    terminal may still show it across two lines, but it copies as one.
    """

    def __init__(self, console: Console) -> None:
        self.console = console
        self.room = max(16, console.width - LABEL - 2)

    def row(self, label: str, value: Any) -> None:
        if not value:
            return
        text = value if isinstance(value, Text) else Text(clean(value))
        head = Text(f"{label:>{LABEL}}  ", style="dim")
        for line in _lines(text, self.room):
            if line.cell_len > self.room:
                if label:
                    self._print(head)
                self._print(line)
            else:
                self._print(Text.assemble(head, line))
            label, head = "", Text(" " * (LABEL + 2))

    def indicator(self, label: str, value: str, style: str = "", lead: str = "", note: str = "") -> None:
        """One hash, host or URL, with what it is before it and who says so after it."""
        line = Text().append(lead, style="dim").append(value, style=style)
        if note:
            line.append(f"  {note}", style="dim")
        if line.cell_len <= self.room:
            return self.row(label, line)
        self.row(label, Text(f"{lead}{note}".strip() or " ", style="dim"))
        self.row("", Text(value, style=style))

    def _print(self, line: Text) -> None:
        self.console.print(line, soft_wrap=True)


def via(*sources: Iterable[str]) -> str:
    """The sources behind a row, such as '[otx, filescan]'."""
    names = list(dict.fromkeys(name for group in sources for name in group))
    return f"[{', '.join(names)}]" if names else ""


def basis(finding: Finding, field: str, values: Iterable[str]) -> str:
    held = finding.origins.get(field, {})
    return via(*(held.get(v, []) for v in values))


def card(console: Console, finding: Finding, number: int, total: int, *, verbose: bool = False) -> None:
    style = BAND[finding.rating]
    left = f" {number}/{total}  {finding.rating.upper()}"
    if finding.rating != "unknown":
        left += f"  {finding.score}"
    if finding.families:
        left += f"   {clean(finding.families[0].name, 40)}"
    right = "  ".join(FLAGS.get(f, f) for f in finding.flags)
    room = console.width - cell_len(left) - cell_len(right) - 1
    aside = right if room >= 2 else ""
    gap = " " * (room if aside else max(0, console.width - cell_len(left) - 1))
    console.print(Text(f"{left}{gap}{aside} ", style=style, no_wrap=True, overflow="crop"))

    sheet = Sheet(console)
    row, facts = sheet.row, finding.facts

    def listed(label: str, field: str, values: list[str], limit: int, shown: list[str] | None = None) -> None:
        """A comma-separated row with the sources behind what is shown."""
        if values:
            text = _joined(shown or values, limit)
            row(label, text.append(f"  {basis(finding, field, values[:limit])}", style="dim"))

    def fact(label: str, *keys: str, text: str = "") -> None:
        held = [k for k in keys if facts.get(k)]
        if held:
            line = Text(text or "  ·  ".join(clean(facts[k], 120) for k in held))
            row(label, line.append(f"  {basis(finding, 'facts', held)}", style="dim"))

    if right and not aside:
        row("flags", Text(right, style="bold"))
    sheet.indicator("hash" if finding.kind == "file" else finding.kind, shown_name(finding), "bold")
    for kind in ("sha256", "sha1", "md5"):
        if finding.hashes.get(kind) not in (None, finding.query):
            sheet.indicator(kind, finding.hashes[kind], "dim")
    row("comment", finding.comment)
    row("summary", finding.summary)
    row("changed", Text(clean(finding.change), style="bold #f5b83d") if finding.change else None)
    if finding.echoes:
        row("echoes", echo_strip(finding.echoes, sheet.room))

    sizes = [clean(facts["file_type"], 80)] if facts.get("file_type") else []
    if facts.get("size"):
        sizes.append(size(facts["size"]))
    fact("file", "file_type", "size", text="  ·  ".join(sizes))
    listed("names", "names", finding.names, 15 if verbose else 5)
    for number_, url in enumerate(finding.urls[: None if verbose else 3]):
        sheet.indicator("" if number_ else "urls", clean(defang(url), URL_LIMIT), note=basis(finding, "urls", [url]))
    fact("product", "product", "description", "company", "copyright")
    fact("signer", "signer")
    fact("compiled", "compiled")
    where = [f"AS{facts['asn']}" if facts.get("asn") else "", *(facts.get(k) for k in ("as_name", "prefix", "country"))]
    fact("network", "asn", "as_name", "prefix", "country", text="  ·  ".join(clean(w, 80) for w in where if w))
    born = [f"{word} {facts[k]}" for k, word in (("created", "registered"), ("expires", "expires")) if facts.get(k)]
    registrar = [clean(facts["registrar"], 80)] if facts.get("registrar") else []
    fact("domain", "created", "expires", "registrar", text="  ·  ".join([*born, *registrar]))
    for label, key in (
        ("reverse", "reverse_dns"),
        ("ports", "ports"),
        ("software", "software"),
        ("page", "page_title"),
    ):
        fact(label, key)
    row("ping", facts.get("ping"))
    row("saved as", facts.get("saved_as"))
    if verbose:
        fact("abuse to", "abuse_contact")
    if finding.engines:
        shown_engines = list(finding.engines.items())[: None if verbose else 6]
        row("engines", Text(", ".join(f"{clean(v, 30)}: {clean(n, 60)}" for v, n in shown_engines)))
    if finding.first_seen or finding.last_seen:
        span = Text(clean(f"{finding.first_seen or '?'} to {finding.last_seen or '?'}"))
        row("seen", span.append(f"  {via(*finding.origins.get('seen', {}).values())}", style="dim"))

    for family in finding.families[: None if verbose else 2]:
        text = Text().append(clean(family.name, 60), style="bold")
        text.append(f"  named by {', '.join(family.sources)}", style="dim")
        row("family", text)
        if family.aliases:
            row("", Text(f"aka {', '.join(clean(a, 40) for a in family.aliases[:5])}  [malpedia]", style="dim"))
        if verbose and family.description:
            row("", Text(clean(family.description, 400), style="dim"))
    for index, claim in enumerate(finding.attribution[: None if verbose else 4]):
        text = Text().append(clean(claim["actor"], 60), style="#f5b83d")
        text.append(f"  not observed, {clean(claim['basis'])}", style="dim")
        row("" if index else "actors", text)
    listed("tags", "tags", finding.tags, 20 if verbose else 10)
    techniques = [f"{t} {n}".strip() for t, n in finding.techniques.items()]
    listed("att&ck", "techniques", list(finding.techniques), 15 if verbose else 5, techniques)
    for index, cve in enumerate(finding.cves[: None if verbose else 5]):
        row("" if index else "cves", _cve(cve))
    listed("yara", "yara", finding.yara, 25 if verbose else 5)
    related = finding.network[: 40 if verbose else 5]
    for index, item in enumerate(related):
        value = item["value"] if item["kind"] == "sample" else defang(item["value"])
        sheet.indicator(
            "" if index else "related",
            clean(value, URL_LIMIT),
            lead=f"{KIND[item['kind']]:<10}",
            note=basis(finding, "network", [item["value"]]),
        )
    if len(finding.network) > len(related):
        row("", Text(f"+{len(finding.network) - len(related)} more", style="dim"))
    for index, report in enumerate(finding.reports[: 8 if verbose else 3]):
        title = clean(report["title"], URL_LIMIT if "://" in report["title"] else 110)
        dated = f"{report['date']}  " if report.get("date") else ""
        text = Text().append(dated, style="dim").append(title).append(f"  [{report['source']}]", style="dim")
        row("" if index else "reports", text)
        if verbose and report["link"] != report["title"]:
            row("", Text(clean(report["link"], URL_LIMIT), style="dim"))

    for index, reason in enumerate(finding.reasons):
        text = Text().append(f"{reason.points:+4d} " if reason.points else "   · ", style=STANCE[reason.stance])
        text.append(f"{reason.source:<14} ").append(clean(reason.text, 110), style="dim")
        row("" if index else "why", text)
    for index, lead in enumerate(finding.leads):
        row("" if index else "next", Text(clean(lead), style="italic"))
    for index, remark in enumerate(finding.context):
        row("" if index else "context", clean(remark, 400))
    if verbose:
        for echo in finding.echoes:
            if echo.state == HIT and echo.link:
                row("link", Text(clean(echo.link, URL_LIMIT), style="dim"))
    for echo in finding.echoes:
        if echo.state == ERROR:
            row("failed", Text(f"{echo.source}: {clean(echo.headline)}", style="dim"))
    console.print()


def wrap_up(console: Console, findings: list[Finding], groups: list[Cluster]) -> None:
    """Batch summary: totals, then what the hashes share."""
    if len(findings) < 2:
        return
    tally = Text("  ")
    for rating, style in BAND.items():
        count = sum(f.rating == rating for f in findings)
        if count:
            tally.append(f" {count} {rating} ", style=style).append(" ")
    console.print(tally)
    if groups:
        console.print(Text("\n  Shared between indicators", style="bold"))
        sheet = Sheet(console)
        for group in groups[:15]:
            members = ", ".join(defang(m)[:24] if "." in m else m[:12] for m in group.members[:6])
            more = "…" if len(group.members) > 6 else ""
            value = defang(group.value) if group.kind in KIND else group.value
            sheet.indicator(KIND.get(group.kind, group.kind), clean(value, URL_LIMIT))
            sheet.row("", Text(f"in {len(group.members)}: {members}{more}", style="dim"))
    console.print()


def source_table(console: Console, sources: list[Source], results: dict[str, Echo] | None = None) -> None:
    table = Table(box=None, padding=(0, 2), header_style="dim")
    for heading in ("", "name", "what it adds", "status"):
        table.add_column(heading, no_wrap=heading == "name")
    for source in sources:
        if not source.ready:
            mark, status = Text("–", style="dim"), Text(f"needs [keys] {source.key_name}", style="dim")
        elif results is None:
            extra = "ready" if source.key or not source.key_name else "ready, better with a key"
            mark, status = Text("●", style="#52b788"), Text(extra)
        else:
            echo = results[source.name]
            good = echo.state != ERROR
            mark = Text("●" if good else "×", style="#52b788" if good else "#ff6b78")
            text = {HIT: "working", MISS: "reachable, test item not listed"}.get(echo.state, "")
            status = Text(clean(text or echo.headline))
        table.add_row(mark, source.name, Text(source.about, style="dim"), status)
    console.print(table)
