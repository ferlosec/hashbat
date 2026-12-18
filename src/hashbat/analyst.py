"""The file card: one verdict, the file it is about, and what each source said.

Three levels: `line` for bulk triage, `card` for an analyst, and `card(verbose=True)` for everything,
campaign context from pulses included. Pulses describe campaigns, not files, so nothing a pulse says
(ATT&CK, actors, CVEs, report titles) is shown as a fact about the file by default.

Layout: one leading space, labels in a 10-character column, values from column 11. Groups are
separated by one blank line. Colour is kept for what carries meaning: the verdict chip, the verdict
words and an exploited CVE. Everything secondary is grey, and nothing has a background but the chip.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from typing import Any

from rich.console import Console
from rich.style import Style
from rich.text import Text

from .models import BENIGN, CONTEXT, ERROR, HIT, MALICIOUS, MISS, SKIPPED, SUSPICIOUS, Echo, Finding
from .palette import STANCE
from .render import KIND, _echoes, clean, defang, size
from .verdict import commands

LABEL = 10  # the label column; values start right after it
NARROW = 80  # below this many columns, labels go on a line of their own
COLUMNS = (12, 12, 27, 3)  # source, verdict, evidence, points in the Verdicts table
SHOWN = {"tags": 5, "links": 4}

SECOND = "#8b949e"  # secondary text
CHIP = {"malicious": "#e5484d", "suspicious": "#f5a524", "clean": "#46a758"}
CHIP_OTHER = "#6e7681"  # unknown and inconclusive
CHIP_INK = "#0a0c0f"
WORD = {MALICIOUS: "#ff6b6f", SUSPICIOUS: "#f5a524", BENIGN: "#46a758"}
EXPLOITED = "#e5484d"
AGAINST = (MALICIOUS, SUSPICIOUS)

# Short names for the pages under Open.
SHORT = {"FileScan.IO": "Filescan", "Hybrid Analysis": "Hybrid Analysis"}

# Tags that describe the file format rather than what the file does. They go last.
FORMAT_TAGS = {
    "exe", "dll", "pe", "pe32", "pe64", "peexe", "pedll", "elf", "macho", "mach-o", "overlay", "golang", "go",
    "dotnet", ".net", "msil", "assembly", "32bits", "64bits", "x86", "x64", "amd64", "arm", "mips", "gui",
    "console", "native", "signed", "unsigned", "invalid-signature", "zip", "rar", "7z", "pdf", "doc", "docx",
    "xls", "xlsx", "lnk", "js", "vbs", "ps1", "html", "text", "executable", "file", "nsis", "inno", "msi",
    "detect-debug-environment", "long-sleeps", "direct-cpu-clock-access", "checks-user-input", "spreader",
    "cmd", "attrib", "icacls", "base64", "certutil", "rundll32", "regsvr32", "schtasks", "wmic", "netsh",
}  # fmt: skip
COMPILERS = re.compile(r"^(?:microsoft_visual_|borland_|mingw|gcc|delphi|vb6|autoit|pyinstaller)")

# Plain words for file types that sources give as MIME types or magic strings. First match wins.
TYPES = (
    (r"\bdll\b|x-sharedlib.*pe|PE32.*DLL", "Windows DLL"),
    (r"x-dosexec|msdownload|PE32|MS-DOS executable|format=pe|portable-executable|peexe", "Windows executable"),
    (r"ELF|x-sharedlib|x-executable|x-elf", "Linux executable"),
    (r"Mach-O|mach-binary", "macOS executable"),
    (r"vnd\.android|android|\bapk\b", "Android app"),
    (r"java-archive|\bjar\b", "Java archive"),
    (r"x-msi|Windows Installer", "Windows installer"),
    (r"pdf", "PDF document"),
    (r"msword|wordprocessing|Microsoft Word", "Word document"),
    (r"ms-excel|spreadsheet|Microsoft Excel", "Excel spreadsheet"),
    (r"powerpoint|presentation", "PowerPoint file"),
    (r"rtf", "RTF document"),
    (r"x-ms-shortcut|MS Windows shortcut|\blnk\b", "Windows shortcut"),
    (r"zip", "ZIP archive"),
    (r"rar", "RAR archive"),
    (r"7z", "7-Zip archive"),
    (r"gzip", "gzip archive"),
    (r"x-tar|tar archive", "tar archive"),
    (r"iso9660|x-iso", "disk image"),
    (r"powershell", "PowerShell script"),
    (r"javascript|ecmascript", "JavaScript"),
    (r"vbscript|\bvbs\b", "VBScript"),
    (r"x-sh\b|shellscript|shell script", "shell script"),
    (r"python", "Python script"),
    (r"bat\b|batch", "batch file"),
    (r"text/html|HTML document", "HTML page"),
    (r"text/plain|ASCII text|UTF-8 Unicode text", "text file"),
)  # fmt: skip


def plain_type(facts: dict[str, Any]) -> str:
    """'Windows executable' for 'application/x-dosexec', and so on. The raw type is kept for -v and --json."""
    text = str(facts.get("file_type") or "")
    if not text:
        return ""
    for pattern, words in TYPES:
        if re.search(pattern, text, re.I):
            return words
    return clean(text.split(";")[0], 40)


def _asked(finding: Finding) -> list[Echo]:
    return [e for e in finding.echoes if e.state in (HIT, MISS) and e.source not in CONTEXT]


def agreement(finding: Finding) -> tuple[int, int, str]:
    """(sources that agree with the rating, sources that answered, how confident that makes it)."""
    asked = _asked(finding)
    side = (BENIGN,) if finding.rating == "clean" else AGAINST
    agree = sum(e.state == HIT and e.stance in side for e in asked)
    level = "high" if agree >= 3 else "medium" if agree == 2 else "low" if agree else ""
    return agree, len(asked), level


def _dim(text: str) -> Text:
    return Text(text, style=SECOND)


def _plain(console: Console) -> bool:
    return console.no_color or console.color_system is None


def hyperlinks(console: Console) -> bool:
    """Whether the terminal can show a name that opens a page (OSC 8)."""
    return console.is_terminal and not console.legacy_windows and os.environ.get("TERM") != "dumb"


class Block:
    """Labelled rows in groups. Wide: label and value on one line. Narrow: the label on its own line."""

    def __init__(self, console: Console) -> None:
        self.console = console
        self.narrow = console.width < NARROW
        self.groups: list[list[Text]] = []

    def group(self) -> None:
        self.groups.append([])

    def line(self, text: Text) -> None:
        if not self.groups:
            self.group()
        self.groups[-1].append(text)

    def row(self, label: str, *values: Text | str | None) -> None:
        shown = [v if isinstance(v, Text) else Text(v) for v in values if v]
        if not shown:
            return
        if self.narrow:
            self.line(Text(" ").append(f"{label}:", style="bold"))
            for value in shown:
                self.line(Text("   ").append_text(value))
            return
        self.line(Text(" ").append(label.ljust(LABEL), style="bold").append_text(shown[0]))
        for value in shown[1:]:
            self.line(Text(" " * (LABEL + 1)).append_text(value))

    def print(self) -> None:
        console = self.console
        plain = _plain(console)
        for group in (g for g in self.groups if g):
            console.print()
            for text in group:
                console.print(_bare(text) if plain else text, soft_wrap=True)


def _bare(text: Text) -> Text:
    """Plain text with its hyperlinks kept: a link is not a colour, and NO_COLOR asks for no styling."""
    out = Text(text.plain)
    for span in text.spans:
        style = span.style if isinstance(span.style, Style) else Style.parse(str(span.style))
        if style.link:
            out.stylize(Style(link=style.link), span.start, span.end)
    return out


# --- the parts of the card --------------------------------------------------------------------------------


def _header(block: Block, finding: Finding) -> None:
    rating = finding.rating
    words = rating.upper() + ("" if rating == "unknown" else f" {finding.score}")
    if _plain(block.console):
        chip = Text(f"[{words}]")
    else:
        style = Style(color=CHIP_INK, bgcolor=CHIP.get(rating, CHIP_OTHER), bold=True)
        chip = Text().append(f" {words} ", style=style)  # the style on the span only: nothing after it is filled
    agree, asked, level = agreement(finding)
    if not asked:
        said = "no source answered"
    elif rating == "unknown":
        said = f"not known to any of {asked} sources"
    else:
        said = f"{agree} of {asked} sources agree"
        said = f"{level} confidence | {said}" if level else said
    block.group()
    block.line(chip.append("  ").append_text(_dim(said)))
    if finding.families:
        lead = finding.families[0]
        line = Text(" ").append(clean(lead.name, 60), style="bold")
        if lead.members:
            line.append(f" ({', '.join(clean(m, 40) for m in lead.members)})", style="bold")
        about = _about(lead.description)
        if about:
            line.append(f"  {about} ").append_text(_dim("(malpedia)"))
        named = ", ".join(lead.sources[:3])
        if lead.weak:  # campaign context, not evidence about the file
            line.append(" ").append_text(_dim(f"(named only in {named} pulses)"))
        elif not about:
            line.append(" ").append_text(_dim(f"(named by {named})"))
        others = [clean(f.name, 40) for f in finding.families[1:3]]
        if others:
            line.append(" ").append_text(_dim(f"(also: {', '.join(others)})"))
        block.line(line)


def _about(description: str) -> str:
    """A family description in one sentence: the first, whole. The terminal wraps it if it must."""
    text = clean(description, 2000)
    first = re.split(r"(?<=[a-z0-9)][.!?])\s+(?=[A-Z])", text, maxsplit=1)[0].rstrip(".")
    # The name is printed beside it, so "WannaCry is ransomware that ..." starts at "ransomware".
    return re.sub(r"^(?:The )?[\w.-]+(?: \([^)]*\))? (?:is|was) (?:an? |the )?", "", first, count=1)


def _identity(block: Block, finding: Finding) -> None:
    facts = finding.facts
    own = {v.lower() for v in finding.hashes.values()} | {finding.query.lower()}
    names = [n for n in finding.names if n.lower() not in own]  # a sample saved under its own hash says nothing
    parts = [clean(names[0], 90) if names else "", plain_type(facts), size(facts["size"]) if facts.get("size") else ""]
    block.group()
    block.row("File", " | ".join(p for p in parts if p))
    hashes = {k: finding.hashes.get(k) or (finding.query if len(finding.query) == n else "")
              for k, n in (("sha256", 64), ("sha1", 40), ("md5", 32))}  # fmt: skip
    for kind, value in hashes.items():
        block.row(kind.upper(), Text(value) if value else None)
    first, last = (str(v or "")[:10] for v in (finding.first_seen, finding.last_seen))
    seen = f"{first} to {last}" if first and last and last != first else first or (f"until {last}" if last else "")
    block.row("Seen", seen)


def _points(finding: Finding) -> dict[str, int]:
    return {r.source: r.points for r in finding.reasons}


def evidence(echo: Echo, finding: Finding) -> str:
    """What a source found, in a few words: '2 reports', '97% AV detection rate', '50+ pulses, 47 ignored'."""
    text = clean(echo.headline, 300).split("; ")[0]
    text = re.sub(r"^(?:very |likely |probably )?(?:malicious|suspicious|benign|clean|harmless|undetected)\b[,:]?\s*",
                  "", text, flags=re.I)  # fmt: skip
    text = re.sub(r"^listed by ", "", text)
    text = re.sub(r"\bin the ", "in ", text)
    parts = [p for p in text.split(", ") if p]
    if len(parts) > 1:  # a score repeats what the verdict and the points already say
        parts = [p for p in parts if not re.fullmatch(r"(?:threat |sandbox )?score [\d.]+/\d+", p)] or parts
    text = ", ".join(parts)
    if echo.pulses:
        ignored = sum(p.get("link") in finding.ignored for p in echo.pulses)
        text += f", {ignored} ignored" if ignored else ""
    return text or (echo.evidence or "")


def _word(echo: Echo) -> tuple[str, str]:
    if echo.stance == BENIGN:
        known = "known-software" in echo.flags or echo.source.startswith("hashlookup")
        return ("known good" if known else "clean"), WORD[BENIGN]
    if echo.stance in WORD:
        return echo.stance, WORD[echo.stance]
    return "no verdict", ""


def _source(echo: Echo, clickable: bool) -> Text:
    """The source's name, opening its own report on the file where the terminal allows it."""
    # A span, not the Text's base style: rows are appended to this Text and must not open the link too.
    return Text().append(echo.source, style=Style(link=echo.link) if clickable and echo.link else "")


def _verdicts(block: Block, finding: Finding, verbose: bool, links: bool) -> None:
    points = _points(finding)
    heard = [e for e in finding.echoes if e.state == HIT]
    heard.sort(key=lambda e: (-points.get(e.source, 0), e.source))
    rows: list[Text] = []
    name_w, word_w, evidence_w, points_w = COLUMNS
    clickable = hyperlinks(block.console) and not links
    for echo in heard:
        address = _dim(f"  {echo.link}") if echo.link and not clickable else Text()
        word, colour = _word(echo)
        found = evidence(echo, finding)
        score = points.get(echo.source, 0)
        shown = f"{score:+d}" if score else "0"
        if block.narrow:
            rows.append(
                _source(echo, clickable).append(": ").append(word, style=colour)
                .append(f", {found}" if found else "").append(" ").append_text(_dim(f"({shown})")).append_text(address)
            )  # fmt: skip
            continue
        row = _source(echo, clickable).append(" " * (name_w - len(echo.source)))
        row.append(word.ljust(word_w), style=colour)
        # Evidence is never cut. One too long for its column pushes that row's points along.
        evidence_text = found.ljust(evidence_w) if len(found) < evidence_w else f"{found} "
        row.append(evidence_text).append_text(_dim(shown.rjust(points_w))).append_text(address)
        rows.append(row)
    unknown = [e.source for e in finding.echoes if e.state == MISS and e.source not in CONTEXT]
    if unknown:
        rows.append(_dim(f"not known to: {', '.join(unknown)}"))
    failed = [f"{e.source} ({clean(e.advice or e.headline, 90)})" for e in finding.echoes if e.state == ERROR]
    if failed:
        rows.append(_dim(f"failed: {', '.join(failed)}"))
    if rows:
        block.group()
        block.row("Verdicts", *rows)


def tags(finding: Finding) -> list[str]:
    """Tags by relevance: what the file does and what it is first, its format last."""
    seen: dict[str, None] = {}
    own = {v.lower() for v in finding.hashes.values()}
    for tag in finding.tags:
        word = clean(tag, 40).strip().lower()
        if word and word not in own and not word.startswith("cve-"):  # CVEs have their own row
            seen.setdefault(word, None)
    family = {w.lower() for f in finding.families for w in (f.name, *f.aliases)}

    def rank(tag: str) -> int:
        return 0 if tag in family else 2 if tag in FORMAT_TAGS or COMPILERS.match(tag) else 1

    return sorted(seen, key=rank)  # stable: within a rank, tags held by most sources stay first


def _tags(finding: Finding, verbose: bool) -> Text | None:
    shown = tags(finding)
    if not shown:
        return None
    limit = None if verbose else SHOWN["tags"]
    text = Text(", ".join(shown[:limit]))
    if limit is not None and len(shown) > limit:
        text.append(" ").append_text(_dim(f"(+{len(shown) - limit})"))
    return text


def _cves(finding: Finding) -> Text | None:
    """CVEs a source ties to the file itself. One a pulse mentions is campaign context, shown with -v."""
    own = {c for e in finding.echoes if e.state == HIT and not e.pulses for c in e.cves}
    parts = []
    for cve in finding.cves:
        if cve["id"] not in own:
            continue
        text = Text(cve["id"])
        if cve.get("exploited"):
            status = "exploited by ransomware" if cve.get("ransomware") else "exploited"
            text.append(" ").append(status, style=EXPLOITED).append(" ").append_text(_dim("(CISA KEV)"))
        else:
            text.append(" ").append_text(_dim(f"({clean(cve.get('origin', ''), 40)})"))
        parts.append(text)
    return Text(", ").join(parts) if parts else None


def _open(block: Block, finding: Finding, verbose: bool, links: bool) -> None:
    pages = list(finding.pivots.items())[: None if verbose else SHOWN["links"]]
    if not pages:
        return
    if links or not hyperlinks(block.console):
        block.row("Open", *(Text(f"{SHORT.get(name, name)}  {page}") for name, page in pages))
        return
    text = Text("  ").join(Text(SHORT.get(name, name), style=Style(link=page)) for name, page in pages)
    block.row("Open", text)


NOTES = (
    ("revoked-cert", "signed with a revoked certificate"),
    ("bad-signature", "the signature does not verify"),
    ("byovd", "legitimate driver that attackers load to reach the kernel: find out why it is there"),
    ("bad-bootloader", "revoked or malicious bootloader: check the Secure Boot revocation list"),
    ("contested", "trusted lists also vouch for it, so check for a false positive"),
    ("live-delivery", "a download link for it is still online"),
)


def _closing(block: Block, finding: Finding, verbose: bool, links: bool) -> None:
    block.group()
    block.row("Tags", _tags(finding, verbose))
    block.row("CVEs", _cves(finding))
    _open(block, finding, verbose, links)
    # Only pivots on a value specific to this file. A family hunt returns thousands of samples: it is in -v.
    block.row("Next", *(c for c in commands(finding) if " --family " not in c or verbose))
    notes = []
    if "hollow" in finding.flags:
        notes.append(finding.summary)
    if finding.change:
        notes.append(f"changed: {clean(finding.change)}")
    notes += [text for flag, text in NOTES if flag in finding.flags]
    block.row("Note", *notes)


# --- the verbose card's extras ----------------------------------------------------------------------------


def _src(sources: Iterable[str]) -> Text:
    names = list(dict.fromkeys(sources))
    return _dim(f" ({', '.join(names)})") if names else Text()


def _detail(block: Block, finding: Finding) -> None:
    facts, stated = finding.facts, finding.origins.get("facts", {})
    block.group()
    block.row("Summary", finding.summary)

    def fact(key: str) -> Text | None:
        return Text(clean(facts[key], 200)).append_text(_src(stated.get(key, []))) if facts.get(key) else None

    block.row("Type", fact("file_type"))
    own = {v.lower() for v in finding.hashes.values()}
    names = [n for n in finding.names if n.lower() not in own]
    block.row("Names", ", ".join(clean(n, 90) for n in names))
    for label, key in (("Imphash", "imphash"), ("Signer", "signer"), ("Compiled", "compiled"),
                       ("Origname", "original_name"), ("Packer", "packer"), ("Product", "product"),
                       ("Company", "company"), ("Compiler", "compiler"), ("SSDEEP", "ssdeep"), ("TLSH", "tlsh"),
                       ("Vhash", "vhash"), ("Mutexes", "mutexes"), ("Processes", "processes")):  # fmt: skip
        block.row(label, fact(key))
    for family in finding.families[:1]:
        if family.aliases:
            block.row("Aliases", Text(", ".join(clean(a, 40) for a in family.aliases)).append_text(_src(["malpedia"])))
        if family.description:
            block.row("About", Text(clean(family.description, 600)).append_text(_src(["malpedia"])))
    techniques = [f for f in finding.others if f.kind == "technique"]
    if techniques:
        block.row("Technique", ", ".join(clean(f.name, 60) for f in techniques))
    unplaced = [f for f in finding.others if f.kind == "unknown"]
    if unplaced:
        block.row(
            "Unplaced", Text(", ".join(clean(f.name, 60) for f in unplaced)).append_text(_dim(" (no list knows these)"))
        )
    engines = [Text(f"{clean(v, 40)}: {clean(n, 80)}").append_text(_src([e.source]))
               for e in finding.echoes if e.state == HIT for v, n in e.engines.items()]  # fmt: skip
    block.row("AV", *engines)
    rates = [
        f"{e.source} {e.detections[0]}/{e.detections[1]}" for e in finding.echoes if e.state == HIT and e.detections
    ]
    block.row("Engines", ", ".join(rates))
    yara: dict[str, list[str]] = {}
    for rule in finding.yara:
        for source in finding.origins.get("yara", {}).get(rule, [])[:1]:
            yara.setdefault(source, []).append(clean(rule, 80))
    block.row("YARA", *(Text(", ".join(rules)).append_text(_src([s])) for s, rules in yara.items()))
    held = finding.origins.get("network", {})
    block.row("Network", *(
        Text(f"{KIND.get(n['kind'], n['kind'])} {defang(n['value']) if n['kind'] != 'sample' else n['value']}")
        .append_text(_src(held.get(n["value"], [])))
        for n in finding.network
    ))  # fmt: skip
    block.row("URLs", *(defang(u) for u in finding.urls))
    block.row("Signals", *(Text("; ".join(clean(s, 120) for s in e.signals)).append_text(_src([e.source]))
                           for e in finding.echoes if e.state == HIT and e.signals))  # fmt: skip
    block.row("Sources", *(Text(f"{e.source}: {clean(e.headline, 200)}  {e.link}".rstrip())
                           for e in finding.echoes if e.state == HIT))  # fmt: skip
    observed = {t: n for e in finding.echoes if e.state == HIT and not e.pulses for t, n in e.techniques.items()}
    block.row("ATT&CK", ", ".join(f"{t} {clean(n, 50)}".strip() for t, n in observed.items()))
    block.row("Advice", *(lead for lead in finding.leads if not lead.startswith("hashbat ")))
    unasked = [e for e in finding.echoes if e.state == SKIPPED]
    if unasked:
        block.row("Unasked", _echoes(unasked))


def _campaign(block: Block, finding: Finding) -> None:
    """Campaign context from pulses. Background for the case, not facts about the file."""
    block.group()
    block.line(Text(" Campaign context", style="bold").append_text(_dim(" (from pulses, not from analysing the file)")))
    total = sum(len(e.pulses) for e in finding.echoes if e.state == HIT)
    if finding.ignored:
        bulk = sum(why.startswith("bulk") for why in finding.ignored.values())
        other = len(finding.ignored) - bulk
        why = [f"{bulk} bulk"] * bool(bulk) + [f"{other} about another family"] * bool(other)
        block.row("Ignored", f"{len(finding.ignored)} of {total} pulses ({', '.join(why)})")
    block.row("Reports", *(
        Text(f"{r['date']} ".lstrip() + clean(r["title"], 120))
        .append_text(_src([r["source"]]))
        .append(f"  {r['link']}")
        for r in finding.reports
    ))  # fmt: skip
    observed = {t for e in finding.echoes if e.state == HIT and not e.pulses for t in e.techniques}
    block.row("ATT&CK", ", ".join(f"{t} {n}".strip() for t, n in finding.techniques.items() if t not in observed))
    block.row("Actors", *(f"{clean(c['actor'], 60)}, not observed, {c['basis']}" for c in finding.attribution))
    own = {c for e in finding.echoes if e.state == HIT and not e.pulses for c in e.cves}
    block.row("CVEs", *(
        Text(c["id"]).append(" exploited" if c.get("exploited") else "").append_text(_src([c.get("origin", "")]))
        for c in finding.cves if c["id"] not in own
    ))  # fmt: skip
    block.row("Context", *finding.context)
    block.row("Scoring", *(
        Text(f"{r.points:+d} " if r.points else "", style=WORD.get(r.stance, "")).append(f"{r.source}: {clean(r.text)}")
        for r in finding.reasons
    ))  # fmt: skip


def card(
    console: Console, finding: Finding, number: int = 1, total: int = 1, *, verbose: bool = False, links: bool = False
) -> None:
    """One file. Only rows with something to say are printed."""
    block = Block(console)
    _header(block, finding)
    _identity(block, finding)
    _verdicts(block, finding, verbose, links)
    _closing(block, finding, verbose, links)
    if verbose:
        _detail(block, finding)
        _campaign(block, finding)
    block.print()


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
    shown = short_hash(finding.query)
    parts = [shown]
    if finding.families:
        lead = finding.families[0]
        parts.append(clean(lead.name, 40) + (" (weak)" if lead.weak else ""))
    if kind := short_type(finding.facts):
        parts.append(kind)
    if asked:
        parts.append(f"{agree}/{asked} sources")
    if finding.first_seen:
        parts.append(f"first {clean(finding.first_seen, 20)}")
    console.print(text.append("  " + "  ".join(parts), style="default"), soft_wrap=True)
