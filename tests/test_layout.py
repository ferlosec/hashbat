"""The default result layout, compared line by line with the reference design. No network."""

import io
import re

import pytest
from rich.console import Console

from hashbat import analyst, cli
from hashbat.engine import Engine
from hashbat.models import Finding

from .wannacry import MD5, SHA1, SHA256, TARGET, wannacry

ESCAPES = re.compile(r"\x1b\]8;[^\x1b]*\x1b\\|\x1b\[[0-9;]*m")
NARROW = f"""\
[MALICIOUS 98]  high confidence | 5 of 8 sources agree
 WannaCryptor  ransomware, worm spreads via EternalBlue (malpedia)

 File:
   WannaCry.exe | Windows executable | 3.4 MB
 SHA256:
   {SHA256}
 SHA1:
   {SHA1}
 MD5:
   {MD5}
 Seen:
   2018-02-05 to 2026-12-15

 Verdicts:
   filescan: malicious, 2 reports (+31)
   cymru: malicious, 97% AV detection rate (+30)
   maltiverse: malicious, 4 feeds, AV ratio 94% (+22)
   hashlookup: suspicious, in malshare.com collection (+7)
   otx: suspicious, 50+ pulses, 47 ignored (+7)
   not known to: urlscan, loldrivers, bootloaders

 Tags:
   exploit, packed, ransomware, rootkit, masquerade (+15)
 CVEs:
   CVE-2017-0147 exploited by ransomware (CISA KEV)
 Open:
   VirusTotal  MalwareBazaar  Triage  Filescan
"""


def draw(width, finding=None, *, colour=False, **options):
    console = Console(file=io.StringIO(), width=width, force_terminal=True, no_color=not colour,
                      color_system="truecolor")  # fmt: skip
    analyst.card(console, finding or wannacry(), **options)
    return console.file.getvalue()


def lines(text):
    return ESCAPES.sub("", text).split("\n")


def test_the_reference_design_at_120_columns():
    # Plain text has no chip to colour, so the chip is bracketed. It takes the same columns, so nothing moves.
    expected = ["", *TARGET.replace(" MALICIOUS 98 ", "[MALICIOUS 98]", 1).split("\n")]
    assert lines(draw(120)) == expected


def test_the_narrow_layout_at_60_columns():
    assert lines(draw(60)) == ["", *NARROW.split("\n")]


def test_no_colour_means_no_escape_codes_but_links():
    text = draw(120)
    assert not re.search(r"\x1b\[[0-9;]*m", text)  # links (OSC 8) are not colour
    assert "\x1b]8;" in text


def test_colours():
    text = draw(120, colour=True)
    rows = text.split("\n")
    backgrounds = [n for n, row in enumerate(rows) if re.search(r"\x1b\[[0-9;]*\b48;", row)]
    assert backgrounds == [1]  # the chip line only
    assert "38;2;10;12;15;48;2;229;72;77m MALICIOUS 98 " in text.replace("\x1b[1;", "\x1b[")
    assert "38;2;255;107;111mmalicious" in text and "38;2;245;165;36msuspicious" in text
    assert "38;2;229;72;77mexploited by ransomware" in text
    assert "38;2;139;148;158m+31" in text and "38;2;139;148;158m(+15)" in text
    assert not re.search(r"\x1b\[[0-9;]*\b(35|95|45|105)m", text)  # no magenta
    assert not re.search(r"38;2;1[5-9]\d;1[0-4]\d;2[0-5]\d", text)  # no purple
    assert "\x1b[1m" in text.replace("\x1b[1;", "\x1b[1m")  # labels bold


def test_points_are_sorted_and_aligned():
    rows = [r for r in lines(draw(120)) if r.startswith((" Verdicts", " " * 11)) and re.search(r"[+-]\d+$", r)]
    assert [r[-3:] for r in rows] == ["+31", "+30", "+22", " +7", " +7"]
    assert len({len(r) for r in rows}) == 1


def test_links_flag_or_a_pipe_shows_addresses():
    text = lines(draw(120, links=True))
    opened = [r for r in text if r.startswith((" Open", " " * 11)) and "https://" in r]
    assert opened[0] == f" Open      VirusTotal  https://www.virustotal.com/gui/file/{SHA256}" and len(opened) == 4
    piped = Console(file=io.StringIO(), width=120)  # not a terminal: no hyperlinks, no colour
    analyst.card(piped, wannacry())
    assert "[MALICIOUS 98]" in piped.file.getvalue() and "https://tria.ge/" in piped.file.getvalue()


def test_failures_unknown_files_and_conflicts():
    finding = wannacry()
    finding.echoes[2].state, finding.echoes[2].advice = "error", "rate limit, add a free key: hashbat init"
    finding.families.append(type(finding.families[0])("Petya", 1.0, ["otx"]))
    text = lines(draw(120, finding))
    assert "           failed: maltiverse (rate limit, add a free key: hashbat init)" in text
    assert text[2].endswith("(malpedia) (also: Petya)")
    unknown = Finding(MD5, hashes={"md5": MD5})
    text = lines(draw(120, unknown))
    assert text[1] == "[UNKNOWN]  no source answered" and f" MD5       {MD5}" in text and " SHA1" not in "\n".join(text)


def test_readable_types():
    for raw, words in (
        ("application/x-dosexec", "Windows executable"), ("PE32 executable (DLL) (GUI) Intel 80386", "Windows DLL"),
        ("application/x-sharedlib", "Linux executable"), ("ELF 64-bit LSB executable", "Linux executable"),
        ("Mach-O 64-bit executable", "macOS executable"), ("application/pdf", "PDF document"),
        ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "Word document"),
        ("application/zip", "ZIP archive"), ("something/odd", "something/odd"),
    ):  # fmt: skip
        assert analyst.plain_type({"file_type": raw}) == words


def test_verbose_keeps_the_style_and_adds_sections():
    text = lines(draw(120, verbose=True))
    reference = ["", *TARGET.replace(" MALICIOUS 98 ", "[MALICIOUS 98]", 1).split("\n")]
    assert text[:17] == reference[:17]  # up to the Verdicts table; -v then lists every tag and link
    assert text[17].endswith("masquerade, peexe, pe32, overlay, 32bits, gui, exe, native, signed, assembly, x86, "
                             "file, executable, msil, console, zip")  # fmt: skip
    assert (
        " Type      application/x-dosexec" in text
        and " Campaign context (from pulses, not from analysing the file)" in text
    )
    assert any(r.startswith(" Aliases   WannaCry, Wcry") for r in text)
    assert " Next      hashbat hunt --family WannaCryptor" in text


@pytest.fixture
def screen(monkeypatch):
    monkeypatch.setattr(Engine, "check", lambda self, target, progress=None: wannacry())
    monkeypatch.setattr(Engine, "active", property(lambda self: ["x"]))


def test_the_command_line_prints_the_same_block(screen, monkeypatch, capsys):
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("COLUMNS", "120")
    assert cli.main([SHA256, "--links"]) == 0
    out = capsys.readouterr().out
    assert "[MALICIOUS 98]  high confidence | 5 of 8 sources agree" in out and "Triage  https://tria.ge/" in out


def test_source_names_open_their_reports_in_a_terminal():
    text = draw(120)
    assert "\x1b]8;id=" in text and "/reports/y/overview\x1b\\filescan\x1b]8;;\x1b\\" in text
    assert "https://www.filescan.io/uploads" not in ESCAPES.sub("", text)  # the name is the link
    shown = lines(draw(120, links=True))
    assert shown[10].endswith("+31  https://www.filescan.io/uploads/x/reports/y/overview")


def test_descriptions_and_evidence_are_never_cut():
    finding = wannacry()
    about = "WannaCry is ransomware that contains a worm component, spreading through SMBv1 with EternalBlue and "
    finding.families[0].description = about + "DoublePulsar, e.g. on unpatched hosts. It was first seen in May 2017."
    finding.echoes[0].headline = "malicious, 2 reports, found by a much longer description than fits"
    text = lines(draw(120, finding))
    assert (
        text[2] == " WannaCryptor  " + about[len("WannaCry is ") :] + "DoublePulsar, e.g. on unpatched hosts (malpedia)"
    )
    assert text[10] == " Verdicts  filescan    malicious   2 reports, found by a much longer description than fits +31"
