"""The analyst card, the one-line view and the data behind them, from canned replies. No network."""

import io
import json
from pathlib import Path

import pytest
from rich.console import Console

from hashbat import analyst, cli, render
from hashbat.cache import Cache
from hashbat.config import Config
from hashbat.engine import Engine
from hashbat.exploits import CveBook
from hashbat.families import FamilyBook, canonical, consensus
from hashbat.models import BENIGN, HIT, MALICIOUS, SUSPICIOUS, Echo
from hashbat.net import Client, NotFound
from hashbat.sources.community import Maltiverse, Otx
from hashbat.sources.knownfiles import Cymru, Hashlookup, LolDrivers
from hashbat.sources.sandboxes import FileScan
from hashbat.targets import Target
from hashbat.verdict import commands, conclude

EXAMPLE = json.loads((Path(__file__).parent / "data" / "example.json").read_text())
SHA256 = "304c528554cbe9dc262dd40cd8d1c8aeaa7fcfc748f456ea5dd86f13e7c91dd1"
SHA1 = "69cba13bff9fddcf437fd821083b893091310038"
MD5 = "faafa4242c9e1d3eb0cac86480d1f94e"
IMPHASH = "ed8b780a3ce7ca4aba78a21f6bc3d4e0"
REPORT = "b3156b2c-4ede-4dcc-aac7-0c93cbe54585"
# Shaped like Malpedia's own entries for these names
MALPEDIA = {
    "win.meterpreter": {"name": "Meterpreter", "aliases": [], "actors": [], "about": ""},
    "win.xmrig": {"name": "xmrig", "aliases": [], "actors": [], "about": "A Monero miner."},
    "win.cobalt_strike": {"name": "Cobalt Strike", "aliases": ["BEACON"], "actors": [], "about": "A red team kit."},
    "win.mimikatz": {"name": "MimiKatz", "aliases": [], "actors": [], "about": ""},
    "win.emotet": {"name": "Emotet", "aliases": ["Geodo"], "actors": [], "about": "A loader. It spreads by mail."},
}


@pytest.fixture
def malpedia():
    return FamilyBook(None, MALPEDIA)


def replies(self, method, url, **kwargs):
    if "filescan.io/api/reports/search" in url:
        return EXAMPLE["search"]
    if f"filescan.io/api/reports/{REPORT}/" in url:
        assert "f:extendedData" in kwargs["params"]["filter"]  # only the parts we read, not a megabyte
        return EXAMPLE["report"]
    if "filescan.io/api/reputation/hash" in url:
        return EXAMPLE["reputation"]
    if "otx.alienvault.com" in url:
        return EXAMPLE["otx"]
    if "dns.google" in url:
        assert kwargs["params"]["name"] in (f"{SHA1}.hash.cymru.com", f"{MD5}.hash.cymru.com")
        return EXAMPLE["cymru"]
    if "loldrivers" in url or "bootloaders" in url:
        return []
    raise NotFound


@pytest.fixture
def example(monkeypatch, malpedia):
    """The real sample, as the keyless sources described it on 2026-12-18."""
    monkeypatch.setattr(Client, "json", replies)
    engine = Engine(Config(), Cache(None), book=malpedia, cves=CveBook(None, {}))
    yield engine.check(Target(SHA256))
    engine.close()


def draw(finding, width=200, **options):
    console = Console(file=io.StringIO(), width=width, force_terminal=False)
    render.card(console, finding, 1, 1, **options)
    return console.file.getvalue()


def lines_of(text, key):
    return [line for line in text.splitlines() if line.startswith(f"{key}: ")]


# --- families -----------------------------------------------------------------------------------------------


def test_meterpreter_is_part_of_metasploit_and_tools_and_techniques_are_told_apart(malpedia):
    assert canonical("Meterpreter") == ("Metasploit", "Meterpreter")
    assert canonical("xmrig") == ("XMRig", "") and canonical("WinRing0x64.sys") == ("WinRing0", "WinRing0x64.sys")
    kinds = {n: malpedia.kind(n) for n in ("Meterpreter", "Metasploit", "XMRig", "EtherHiding", "Emotet", "Nope")}
    assert kinds == {
        "Meterpreter": "tool", "Metasploit": "tool", "XMRig": "tool", "EtherHiding": "technique", "Emotet": "family",
        "Nope": "unknown",
    }  # fmt: skip


def pulse(families, count=25):
    return {"title": "t", "link": f"l{families}", "date": "", "indicators": count, "families": families,
            "techniques": {}, "adversary": "", "cves": []}  # fmt: skip


def test_the_example_merges_metasploit_and_keeps_etherhiding_out_of_family(malpedia):
    otx = Echo("otx", HIT, MALICIOUS, 0.75, pulses=[pulse(["EtherHiding", "XMRig", "Metasploit", "Meterpreter"])])
    families, others = consensus([otx], {"otx": 0.6}, malpedia)
    lead = families[0]
    assert (lead.name, lead.members, lead.kind, lead.mentions, lead.weak) == (
        "Metasploit",
        ["Meterpreter"],
        "tool",
        {"otx": 2},
        True,
    )
    assert [f.name for f in families] == ["Metasploit", "XMRig"] and families[1].conflicting
    assert [(f.name, f.kind) for f in others] == [("EtherHiding", "technique")]


def test_a_family_named_about_the_file_is_not_weak_and_leads(malpedia):
    scan = Echo("filescan", HIT, MALICIOUS, 0.9, families={"Emotet": 1})
    otx = Echo("otx", HIT, MALICIOUS, 0.7, pulses=[pulse(["Emotet", "Cobalt Strike Beacon"])])
    families, _ = consensus([scan, otx], {"filescan": 0.8, "otx": 0.6}, malpedia)
    assert families[0].name == "Emotet" and not families[0].weak and families[0].mentions == {"filescan": 1, "otx": 1}
    assert families[0].description == "A loader. It spreads by mail."
    # A stray pulse mention does not sit beside a family that a source named about the file.
    assert [f.name for f in families] == ["Emotet"]
    pulses_only, _ = consensus([otx], {"otx": 0.6}, malpedia)
    assert ("Cobalt Strike", ["Cobalt Strike Beacon"], True) in [(f.name, f.members, f.weak) for f in pulses_only]


def test_unknown_names_from_pulses_alone_never_become_the_family(malpedia):
    otx = Echo("otx", HIT, SUSPICIOUS, 0.5, pulses=[pulse(["MinerMonitor"])])
    families, others = consensus([otx], {"otx": 0.6}, malpedia)
    assert families == [] and [(f.name, f.kind) for f in others] == [("MinerMonitor", "unknown")]
    said = Echo("filescan", HIT, MALICIOUS, 0.9, families={"MinerMonitor": 1})
    assert consensus([said], {"filescan": 0.8}, malpedia)[0][0].name == "MinerMonitor"


# --- sources ------------------------------------------------------------------------------------------------


def test_filescan_reads_the_report_and_reputation(answer):
    source = answer(FileScan, {"reports/search": EXAMPLE["search"], f"reports/{REPORT}/": EXAMPLE["report"],
                               "reputation/hash": EXAMPLE["reputation"]})  # fmt: skip
    echo = source.lookup("sha256", SHA256)
    assert echo.hashes == {"sha256": SHA256, "sha1": SHA1, "md5": MD5}
    assert echo.detections == (3, 16) and echo.facts["score"] == 75 and echo.facts["size"] == 22546760
    assert echo.facts["imphash"] == IMPHASH and "packer" not in echo.facts  # a heuristic guess on an unpacked file
    assert echo.facts["compiler"] == "Go 1.18.X-1.24.0" and "compiled" not in echo.facts  # a zero timestamp
    assert echo.signals[0] == "PE imports APIs used for code injection (thread execution hijacking)"
    assert "Found a golang build artifact" not in echo.signals  # no threat, so no finding
    assert echo.engines == {"IKARUS": "Trojan.WinGo.Agent", "OPSWAT Predictive Alin AI": "Win/malicious_85"}
    assert echo.yara[:2] == ["anti_dbg", "disable_dep"] and "MD5" not in echo.yara
    assert echo.techniques["T1055.003"] == "Thread Execution Hijacking"
    assert echo.headline == "likely malicious, 2 reports, score 75/100" and "/reports/" in echo.link
    assert echo.first_seen == "2026-12-13" and echo.last_seen == "2026-12-15"


def test_filescan_keeps_the_search_verdict_when_the_report_fails(answer):
    source = answer(FileScan, {"reports/search": EXAMPLE["search"], f"reports/{REPORT}/": NotFound(),
                               "reputation/hash": NotFound()})  # fmt: skip
    echo = source.lookup("sha256", SHA256)
    assert echo.stance == MALICIOUS and echo.signals == ["report details unavailable (NotFound)"]


def test_otx_names_the_hash_it_files_the_sample_under(answer):
    echo = answer(Otx, {"otx": EXAMPLE["otx"]}).lookup("sha256", SHA256)
    assert echo.hashes == {"md5": MD5} and len(echo.pulses) == 3


def test_cymru_gives_its_rate_as_a_fact(answer):
    echo = answer(Cymru, {"dns.google": EXAMPLE["cymru"]}).lookup("sha1", SHA1)
    assert echo.facts == {"av_rate": 13} and echo.evidence == "AV 13%"


def test_hashlookup_and_maltiverse_keep_what_they_used_to_drop(answer):
    hit = {"FileName": "x.dll", "SHA-1": SHA1.upper(), "mimetype": "application/x-dosexec", "TLSH": "T1AB",
           "SSDEEP": "3:a:b", "hashlookup:parent-total": 4, "hashlookup:trust": 90}  # fmt: skip
    echo = answer(Hashlookup, {"hashlookup": hit}).lookup("sha1", SHA1)
    wanted = {"file_type": "application/x-dosexec", "tlsh": "T1AB", "ssdeep": "3:a:b", "packages": 4}
    assert wanted.items() <= echo.facts.items()
    sample = {"classification": "malicious", "sha256": SHA256, "filename": ["a.exe"], "mutex": ["Global\\m1"],
              "process_list": [{"name": "a.exe"}], "av_ratio": 94,
              "network_suricata_alert": [{"description": "SURICATA IPv4 invalid checksum"},
                                         {"description": "ET MALWARE Beacon"}]}  # fmt: skip
    echo = answer(Maltiverse, {"maltiverse": sample}).lookup("sha256", SHA256)
    assert echo.signals == ["ET MALWARE Beacon"] and echo.facts["mutexes"] == "Global\\m1"
    assert echo.evidence == "malicious, AV 94%"


def test_loldrivers_reads_the_evidence_block(answer, monkeypatch):
    entry = {"Id": "abc", "Category": "vulnerable driver", "Tags": ["driver_090d409f.sys"], "MitreID": "T1068",
             "KnownVulnerableSamples": [{"SHA256": SHA256, "ResearchEvidence": {
                 "OriginalFilename": "RWTKrl.sys", "Company": "Pinchins", "Imphash": IMPHASH,
                 "CreationTimestamp": "2017-05-16 04:13:17", "Publisher": "Pinchins Technology"}}]}  # fmt: skip
    source = answer(LolDrivers, {})
    monkeypatch.setattr(source.dataset, "path", Path("/nonexistent/loldrivers.json"))
    monkeypatch.setattr(Client, "json", lambda *a, **k: [entry])
    monkeypatch.setattr(type(source.dataset), "load", lambda self, client, reduce: reduce([entry]))
    echo = source.lookup("sha256", SHA256)
    assert echo.names == ["RWTKrl.sys"] and echo.facts["imphash"] == IMPHASH
    assert echo.facts["signer"] == "Pinchins Technology" and echo.facts["compiled"] == "2017-05-16"


# --- the default card, line by line ----------------------------------------------------------------------


def test_the_example_card(example):
    assert draw(example).split("\n") == [
        "",
        "[MALICIOUS 80]  high confidence | 3 of 8 sources agree",
        " Metasploit (Meterpreter) (named only in otx pulses) (also: XMRig, SweetPotato)",
        "",
        " File      1.exe | Windows executable | 21.5 MB",
        f" SHA256    {SHA256}",
        f" SHA1      {SHA1}",
        f" MD5       {MD5}",
        " Seen      2026-12-10 to 2026-12-17",
        "",
        " Verdicts  filescan    malicious   2 reports                  +40  "
        f"https://www.filescan.io/uploads/6b213401353c2b5bef0df6be/reports/{REPORT}/overview",
        f"           otx         malicious   3 pulses, 2 ignored        +29  https://otx.alienvault.com/indicator/file/{SHA256}",
        "           cymru       suspicious  13% AV detection rate      +10  https://hash.cymru.com",
        "           not known to: maltiverse, urlscan, hashlookup, loldrivers, bootloaders",
        "",
        " Tags      anti-vm, peexe, overlay, golang",
        f" Open      VirusTotal  https://www.virustotal.com/gui/file/{SHA256}",
        f"           MalwareBazaar  https://bazaar.abuse.ch/sample/{SHA256}/",
        f"           Triage  https://tria.ge/s?q={SHA256}",
        f"           Filescan  https://www.filescan.io/uploads/6b213401353c2b5bef0df6be/reports/{REPORT}/overview",
        f" Next      hashbat hunt --imphash {IMPHASH}",
        "",
    ]


def test_pulse_claims_stay_out_of_the_default_card(example):
    text = draw(example)
    for word in ("EtherHiding", "NemesIIS", "CVE-", "T1053", "T1055", "Cobalt Strike", "Mallox", "ATT&CK"):
        assert word not in text
    verbose = draw(example, verbose=True)
    before, context = verbose.split(" Campaign context (from pulses, not from analysing the file)\n")
    assert " Technique EtherHiding" in before and " Unplaced  MinerMonitor" in before
    assert " ATT&CK    T1055.003 Thread Execution Hijacking" in before  # filescan observed it in the file
    assert "NemesIIS" in context and "T1053.005" in context and "T1055.003" not in context


def test_verbose_shows_every_page_and_the_details(example):
    verbose = draw(example, verbose=True)
    for page in ("virustotal.com/gui/file/", "bazaar.abuse.ch/sample/", "tria.ge", "hybrid-analysis.com",
                 "any.run", "unpac.me", "filescan.io/uploads/", "otx.alienvault.com/indicator/file/"):  # fmt: skip
        assert page in verbose
    for row in (f" Imphash   {IMPHASH} (filescan)", " Type      application/x-msdownload; format=pe64 (filescan)",
                " AV        IKARUS: Trojan.WinGo.Agent (filescan)", " Engines   filescan 3/16",
                " Scoring   +40 filescan: likely malicious, 2 reports, score 75/100"):  # fmt: skip
        assert row in verbose


def test_open_names_are_hyperlinks_in_a_terminal(example):
    # rich keeps a style's codes from its first use, so every test that draws in colour uses truecolor
    console = Console(file=io.StringIO(), width=200, force_terminal=True, color_system="truecolor")
    render.card(console, example, 1, 1)
    text = console.file.getvalue()
    assert "\x1b]8;id=" in text and f"https://www.virustotal.com/gui/file/{SHA256}\x1b\\VirusTotal" in text


def test_nothing_is_folded_at_fifty_columns(example, monkeypatch):
    monkeypatch.setenv("COLUMNS", "50")
    console = Console(file=io.StringIO())
    render.card(console, example, 1, 1, verbose=True)
    text = console.file.getvalue()
    assert console.width == 50 and " SHA256:\n   " + SHA256 + "\n" in text
    for value in (SHA256, SHA1, MD5, IMPHASH, f"https://www.virustotal.com/gui/file/{SHA256}"):
        assert value in text


def finding_with(*echoes, book=None, cves=None):
    return conclude(Target(SHA256), {"sha256": SHA256}, list(echoes), {}, book or FamilyBook(None, MALPEDIA), cves)


def test_signer_network_and_notes():
    vt = Echo(
        "virustotal", HIT, MALICIOUS, 0.95, "50/70 engines", detections=(50, 70), flags=["signed", "revoked-cert"],
        facts={"signer": "Evil Corp", "compiled": "2024-01-02", "original_name": "svc.exe", "packer": "UPX"},
        network=[{"kind": "c2", "value": f"10.0.0.{n}:443"} for n in range(7)], cves=["CVE-2024-1"],
        engines={f"Vendor{n}": f"Trojan.X{n}" for n in range(7)},
    )  # fmt: skip
    kev = CveBook(None, {"CVE-2024-1": {"name": "", "added": "", "ransomware": False}})
    found = finding_with(vt, cves=kev)
    text = draw(found)
    assert " Verdicts  virustotal  malicious   50/70 engines" in text
    assert " CVEs      CVE-2024-1 exploited (CISA KEV)" in text  # tied to the file by a source, not by a pulse
    assert " Note      signed with a revoked certificate" in text and "hashbat hosts" not in text
    verbose = draw(found, verbose=True)
    for row in (" Signer    Evil Corp (virustotal)", " Compiled  2024-01-02 (virustotal)",
                " Origname  svc.exe (virustotal)", " Packer    UPX (virustotal)", " Network   C2 10[.]0[.]0[.]0:443"):  # fmt: skip
        assert row in verbose
    assert verbose.count("Vendor") == 7 and verbose.count("C2 10[.]0[.]0[.]") == 7


def test_failures_say_what_to_do_and_quiet_cards_stay_short():
    failed = Echo("otx", "error", headline="timed out", advice="timed out, run it again or raise 'timeout'")
    text = draw(finding_with(failed))
    assert " Verdicts  failed: otx (timed out, run it again or raise 'timeout')" in text
    assert "Tags" not in text and "Next" not in text and "Open" in text


def test_commands_are_runnable_and_quoted():
    echo = Echo("triage", HIT, MALICIOUS, 1, families={"Cobalt Strike": 1}, facts={"imphash": "abc"},
                network=[{"kind": "contacted", "value": "https://evil.com/a?b=1&c=2"}, {"kind": "c2", "value": "https://evil.com/$(rm -rf ~)"}])  # fmt: skip
    found = finding_with(echo)
    assert list(commands(found)) == ["hashbat hunt --imphash abc", "hashbat hunt --family 'Cobalt Strike'"]
    echo.facts["imphash"] = "abc; rm -rf ~"
    assert list(commands(finding_with(echo)))[0] == "hashbat hunt --imphash 'abc; rm -rf ~'"
    assert found.leads[:2] == list(commands(found))


def test_hunt_takes_the_field_as_an_option(monkeypatch):
    seen = []
    monkeypatch.setattr(
        cli, "Batch", lambda args, out, err: seen.append(args.query) or (_ for _ in ()).throw(SystemExit)
    )
    with pytest.raises(SystemExit):
        cli.main(["hunt", "--imphash", IMPHASH])
    with pytest.raises(SystemExit):
        cli.main(["hunt", "--family", "Metasploit"])
    assert seen == [f"imphash:{IMPHASH}", "family:Metasploit"]
    assert cli.main(["hunt", "--family", "A", "--tag", "b"]) == 2 and cli.main(["hunt"]) == 2


# --- one line per indicator ---------------------------------------------------------------------------------


def test_quiet_line(example):
    console = Console(file=io.StringIO(), width=200, force_terminal=False)
    analyst.line(console, example)
    assert (
        console.file.getvalue()
        == "MALICIOUS 80  304c5285…91dd1  Metasploit (weak)  pe64  3/8 sources  first 2026-12-10\n"
    )


def test_quiet_flag_prints_one_line_and_no_banner(monkeypatch, capsys, example):
    monkeypatch.setattr(Engine, "check", lambda self, target, progress=None: example)
    monkeypatch.setattr(Engine, "active", property(lambda self: ["filescan"]))
    assert cli.main(["-q", SHA256, "--no-cache"]) == 0
    out = capsys.readouterr().out
    assert out.splitlines() == ["MALICIOUS 80  304c5285…91dd1  Metasploit (weak)  pe64  3/8 sources  first 2026-12-10"]
    assert cli.main(["--json", SHA256, "--no-cache"]) == 0 and SHA256 in capsys.readouterr().out  # full hash here


@pytest.mark.parametrize(
    "file_type,short",
    [
        ("application/x-msdownload; format=pe64", "pe64"),
        ("PE32+ executable (GUI) x86-64", "pe64"),
        ("PE32 executable (GUI) Intel 80386", "pe32"),
        ("ELF 64-bit LSB executable", "elf"),
        ("application/pdf", "pdf"),
    ],
)
def test_short_types(file_type, short):
    assert analyst.short_type({"file_type": file_type}) == short


def test_clean_files_get_no_pivots():
    known = Echo("hashlookup", HIT, BENIGN, 0.9, "known software", flags=["known-software"])
    found = finding_with(known)
    assert found.rating == "clean" and commands(found) == {} and "NEXT" not in draw(found)
