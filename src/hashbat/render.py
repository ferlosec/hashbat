"""Terminal output.

Everything that came from the network goes through `clean` and into rich Text
objects, never markup strings, so a hostile filename cannot move the cursor or
restyle the report.
"""

from __future__ import annotations

import unicodedata
from typing import Any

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
    text = Text(", ".join(clean(defang(i) if "://" in i else i, 90) for i in items[:limit]))
    if len(items) > limit:
        text.append(f"  +{len(items) - limit} more", style="dim")
    return text


def shown_name(finding: Finding) -> str:
    return finding.query if finding.kind == "file" else clean(defang(finding.query), 300)


def _cves(cves: list[dict[str, Any]]) -> Text:
    text = Text()
    for cve in cves[:10]:
        text.append(", " if text else "").append(cve["id"])
        if cve["exploited"]:
            text.append(" exploited" + (" by ransomware" if cve["ransomware"] else ""), style="#ff6b78")
        elif (cve["epss"] or 0) >= 0.1:
            text.append(f" {cve['epss']:.0%} likely", style="#f5b83d")
    return text


def echo_strip(echoes: list[Echo]) -> Text:
    """Every source on one line: filled = knows the file, hollow = does not, x = failed."""
    strip = Text()
    for echo in echoes:
        if strip:
            strip.append("  ")
        if echo.state == HIT:
            strip.append("●\u00a0", style=STANCE[echo.stance]).append(echo.source)
        elif echo.state == MISS:
            strip.append(f"○\u00a0{echo.source}", style="dim")
        elif echo.state == ERROR:
            strip.append("×\u00a0", style="#ff6b78").append(echo.source, style="dim")
        else:
            strip.append(f"–\u00a0{echo.source}", style="dim")
    return strip


def card(console: Console, finding: Finding, number: int, total: int, *, verbose: bool = False) -> None:
    style = BAND[finding.rating]
    left = f" {number}/{total}  {finding.rating.upper()}"
    if finding.rating != "unknown":
        left += f"  {finding.score}"
    if finding.families:
        left += f"   {clean(finding.families[0].name, 40)}"
    right = "  ".join(FLAGS.get(f, f) for f in finding.flags)
    room = max(0, console.width - len(left) - len(right) - 1)
    console.print(Text(left + " " * room + right + " ", style=style, no_wrap=True, overflow="crop"))

    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="dim", width=10, justify="right", no_wrap=True)
    grid.add_column(overflow="fold")

    def row(label: str, value: Any) -> None:
        if value:
            grid.add_row(label, value if isinstance(value, Text) else Text(clean(value)))

    row("hash" if finding.kind == "file" else finding.kind, Text(shown_name(finding), style="bold"))
    for kind in ("sha256", "sha1", "md5"):
        if finding.hashes.get(kind) not in (None, finding.query):
            row(kind, Text(finding.hashes[kind], style="dim"))
    row("comment", finding.comment)
    row("summary", finding.summary)
    row("changed", Text(clean(finding.change), style="bold #f5b83d") if finding.change else None)
    if finding.echoes:
        row("echoes", echo_strip(finding.echoes))

    facts = finding.facts
    detail = [clean(facts["file_type"], 80)] if facts.get("file_type") else []
    if facts.get("size"):
        detail.append(size(facts["size"]))
    row("file", "  ·  ".join(detail))
    row("names", _joined(finding.names, 15 if verbose else 5) if finding.names else None)
    row(
        "product",
        "  ·  ".join(clean(facts[k], 80) for k in ("product", "description", "company", "copyright") if facts.get(k)),
    )
    row("signer", facts.get("signer"))
    row("compiled", facts.get("compiled"))
    where = [f"AS{facts['asn']}" if facts.get("asn") else "", *(facts.get(k) for k in ("as_name", "prefix", "country"))]
    row("network", "  ·  ".join(clean(w, 80) for w in where if w))
    born = [
        f"{word} {facts[key]}" for key, word in (("created", "registered"), ("expires", "expires")) if facts.get(key)
    ]
    row("domain", "  ·  ".join([*born, *filter(None, [facts.get("registrar")])]))
    row("reverse", facts.get("reverse_dns"))
    row("ports", facts.get("ports"))
    row("software", facts.get("software"))
    row("page", facts.get("page_title"))
    row("ping", facts.get("ping"))
    row("saved as", facts.get("saved_as"))
    row("abuse to", facts.get("abuse_contact") if verbose else None)
    if finding.engines:
        shown_engines = list(finding.engines.items())[: None if verbose else 6]
        row("engines", Text(", ".join(f"{clean(v, 30)}: {clean(n, 60)}" for v, n in shown_engines)))
    if finding.first_seen or finding.last_seen:
        row("seen", f"{finding.first_seen or '?'} to {finding.last_seen or '?'}")

    for family in finding.families[: None if verbose else 2]:
        text = Text(clean(family.name, 60), style="bold")
        text.append(f"  {len(family.sources)} source{'s' * (len(family.sources) != 1)}", style="dim")
        if family.aliases:
            text.append(f"  aka {', '.join(clean(a, 40) for a in family.aliases[:5])}", style="dim")
        if family.actors:
            text.append(f"  linked to {', '.join(clean(a, 40) for a in family.actors[:3])}", style="#f5b83d")
        row("family", text)
        if verbose and family.description:
            row("", Text(clean(family.description, 400), style="dim"))
    row("actors", _joined(finding.actors, 6) if finding.actors else None)
    row("tags", _joined(finding.tags, 20 if verbose else 10) if finding.tags else None)
    if finding.techniques:
        row("att&ck", _joined([f"{t} {n}".strip() for t, n in finding.techniques.items()], 15 if verbose else 5))
    row("cves", _cves(finding.cves) if finding.cves else None)
    row("yara", _joined(finding.yara, 25 if verbose else 5) if finding.yara else None)
    if finding.network:
        shown = finding.network[: 40 if verbose else 5]
        text = Text()
        for item in shown:
            text.append("\n" if text else "").append(f"{KIND[item['kind']]:<10}", style="dim")
            text.append(clean(item["value"] if item["kind"] == "sample" else defang(item["value"]), 160))
        if len(finding.network) > len(shown):
            text.append(f"\n+{len(finding.network) - len(shown)} more", style="dim")
        row("related", text)
    for report in finding.reports[: 8 if verbose else 3]:
        row("report", Text(clean(report["title"], 110)).append(f"  {clean(report['link'])}" if verbose else "", "dim"))

    if finding.reasons:
        why = Text()
        for reason in finding.reasons:
            why.append("\n" if why else "")
            why.append(f"{reason.points:+4d} " if reason.points else "   · ", style=STANCE[reason.stance])
            why.append(f"{reason.source:<15}").append(clean(reason.text, 110), style="dim")
        row("why", why)
    for lead in finding.leads:
        row("next", Text(clean(lead), style="italic"))
    if verbose:
        for echo in finding.echoes:
            if echo.state == HIT and echo.link:
                row("link", Text(clean(echo.link), style="dim"))
    for echo in finding.echoes:
        if echo.state == ERROR:
            row("failed", Text(f"{echo.source}: {clean(echo.headline)}", style="dim"))
    console.print(grid)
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
        table = Table(
            title="Shared between indicators", title_justify="left", title_style="bold", box=None, padding=(0, 2)
        )
        for heading in ("trait", "value", "seen in"):
            table.add_column(heading, style="dim" if heading == "trait" else "", header_style="dim", overflow="fold")
        for group in groups[:15]:
            members = ", ".join(defang(m)[:24] if "." in m else m[:12] for m in group.members[:6]) + (
                "…" if len(group.members) > 6 else ""
            )
            value = defang(group.value) if group.kind in KIND else group.value
            table.add_row(
                KIND.get(group.kind, group.kind), Text(clean(value, 90)), Text(f"{len(group.members)}: {members}")
            )
        console.print(table)
    console.print()


def source_table(console: Console, sources: list[Source], results: dict[str, Echo] | None = None) -> None:
    table = Table(box=None, padding=(0, 2), header_style="dim")
    for heading in ("", "name", "what it adds", "status"):
        table.add_column(heading, overflow="fold")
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
