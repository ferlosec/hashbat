"""Hunting, retrohunts, downloads, exports and the batch options."""

import csv
import gzip
import hashlib
import io
import json
import socket

import pytest

from hashbat import cli, export, fetch, hunt, virustotal, watch
from hashbat.cache import Cache
from hashbat.config import Config
from hashbat.engine import Engine
from hashbat.exploits import CveBook
from hashbat.models import HIT, MALICIOUS, Echo, Family, Finding
from hashbat.net import Client, NotFound, SourceError
from hashbat.sources.antivirus import VirusTotal
from hashbat.targets import Target
from hashbat.verdict import conclude

A, B = "a1" * 32, "b2" * 32
SHA256 = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"


@pytest.fixture
def engine(book):
    keys = {"abusech": "k", "valhalla": "k", "otx": "k", "virustotal": "SECRET"}
    return Engine(Config(keys=keys), Cache(None), book=book, cves=CveBook(None, {}))


@pytest.fixture
def replies(monkeypatch):
    def install(table):
        calls = []

        def fake(self, method, url, **kwargs):
            calls.append((method, url, kwargs))
            body = next((b for f, b in table.items() if f in url), NotFound())
            if isinstance(body, Exception):
                raise body
            return body

        monkeypatch.setattr(Client, "json", fake)
        return calls

    return install


def test_hunt_merges_providers_and_applies_filters(engine, replies):
    when = "Mon, 28 Dec 2020 09:45:12 GMT"
    replies({
        "keyword-matches": {"results": [
            {"hash": A, "rulename": "MAL_X", "positives": 40, "timestamp": when},
            {"hash": B, "rulename": "MAL_X", "positives": 1, "timestamp": when},
        ]},
        "mb-api": {"query_status": "ok", "data": [{"sha256_hash": A, "signature": "X", "first_seen": "2020-12-01"}]},
        "threatfox": {"query_status": "ok", "data": [{"ioc": "45.9.148.3:443", "malware_printable": "X"}]},
        "search/pulses": SourceError("HTTP 500"),
    })  # fmt: skip
    targets, notes = hunt.hunt(engine, "emotet", min_detections=5)
    assert [t.value for t in targets] == [A, "45.9.148.3"] and notes["otx"] == "HTTP 500"
    assert not hunt.hunt(engine, "rule:x", max_age=1)[0]
    with pytest.raises(ValueError):
        hunt.hunt(engine, "imphash:")


def test_hunt_guesses_attack_ids():
    assert hunt.parse("t1059.001") == ("technique", "T1059.001")
    assert hunt.parse("imphash:AB") == ("imphash", "AB") and hunt.parse("APT29") == ("any", "APT29")


RULES = """
import "pe"
// rule Commented { condition: true }
/* rule Blocked { } */
private rule Helper { condition: true }
rule First : tag { strings: $a = "rule Quoted {" $b = /rule Regex/ condition: $a }
global rule Second { condition: Helper }
"""


def test_rule_names():
    assert virustotal.rule_names(RULES) == ["First", "Second"]


def test_retrohunt_follows_pages_only_on_virustotal(engine, replies):
    row = {"id": A, "attributes": {"last_analysis_stats": {"malicious": 9, "undetected": 60}},
           "context_attributes": {"rule_name": "First"}}  # fmt: skip
    evil = {"data": [row, {"id": B, "error": {}}], "links": {"next": "https://evil.test/x"}}
    replies({"matching_files": evil})
    with pytest.raises(SourceError, match="unexpected host"):
        list(virustotal.retrohunt(virustotal.client(engine), "user-1"))
    with pytest.raises(ValueError):
        list(virustotal.retrohunt(virustotal.client(engine), "../users"))


def test_retrohunt_command(engine, replies, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_engine", lambda args: engine)
    row = {"id": A, "attributes": {"last_analysis_stats": {"malicious": 50, "undetected": 20}},
           "context_attributes": {"rule_name": "First"}}  # fmt: skip
    replies({"matching_files": {"data": [row]}, "retrohunt_jobs/user-1": {
        "data": {"attributes": {"rules": RULES, "status": "finished"}}}})  # fmt: skip
    assert cli.main(["retrohunt", "user-1", "--json"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["comment"] == "First" and "without a match: Second" in captured.err


def test_deep_virustotal_tells_c2_from_background_noise(answer):
    def host(name, bad):
        return {"id": name, "attributes": {"last_analysis_stats": {"malicious": bad}}}

    source = answer(VirusTotal, {
        "behaviour_mitre_trees": {"data": {"Box": {"tactics": [{"techniques": [{"id": "T1055", "name": "Injection"}]}]}}},
        "contacted_domains": {"data": [host("evil.com", 20), host("windowsupdate.com", 0)]},
        "contacted_ips": NotFound(),
        "comments": {"data": [{"attributes": {"text": "seen in\nthe wild", "tags": ["apt"]}}]},
        "/files/": {"data": {"attributes": {"last_analysis_stats": {"malicious": 60, "undetected": 5},
                    "last_analysis_results": {"Microsoft": {"result": "Trojan:Win32/X"}, "Odd": {"result": "y"}}}}},
    }, deep=True)  # fmt: skip
    echo = source.lookup("sha256", SHA256)
    assert [n["kind"] for n in echo.network] == ["c2", "contacted"] and echo.techniques == {"T1055": "Injection"}
    assert echo.engines == {"Microsoft": "Trojan:Win32/X"} and echo.reports[0]["title"] == "seen in the wild"


def test_debug_log_never_holds_a_key(engine):
    assert "SECRET" not in engine.client._loggable("https://x.test/users/SECRET?apikey=SECRET#SECRET")


def test_fetched_samples_stay_wrapped(engine, monkeypatch, tmp_path):
    monkeypatch.setattr(Client, "download", lambda *_, **__: b"PK\x03\x04locked")
    path, note = fetch.sample(engine, A, tmp_path / "in")
    assert path.name == f"{A}.zip" and path.stat().st_mode & 0o777 == 0o600 and "infected" in note
    monkeypatch.setattr(Client, "download", lambda *_, **__: b'{"query_status": "file_not_found"}')
    with pytest.raises(SourceError, match="does not have it"):
        fetch.sample(engine, A, tmp_path)
    (tmp_path / "x.gz").write_bytes(gzip.compress(b"hi"))
    assert fetch.verify_gzip(tmp_path / "x.gz", hashlib.sha256(b"hi").hexdigest())


@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.8", "169.254.169.254", "::1"])
def test_payload_urls_cannot_reach_inside(engine, monkeypatch, tmp_path, address):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_: [(0, 0, 0, "", (address, 0))])
    with pytest.raises(SourceError, match="private address"):
        fetch.payload(engine, "http://sneaky.com/x", tmp_path)


def test_payload_is_saved_inert(engine, monkeypatch, tmp_path):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_: [(0, 0, 0, "", ("93.184.216.34", 0))])
    monkeypatch.setattr(Client, "download", lambda *_, **__: b"MZ payload")
    path, target = fetch.payload(engine, "http://evil.com/../../x.exe", tmp_path)
    assert path.parent == tmp_path and path.name == f"{target.value}.malware" and not path.stat().st_mode & 0o111


@pytest.fixture
def findings(book):
    links = [{"kind": "c2", "value": "45.9.148.3:8443"}, {"kind": "c2", "value": "evil.com"},
             {"kind": "delivery", "value": "http://evil.com/a?x=1"}, {"kind": "delivery", "value": "http://evil.com/'\") or 1=1"}, {"kind": "contacted", "value": "good.com"}]  # fmt: skip
    echo = Echo("x", HIT, MALICIOUS, 1, families={"Emotet": 1}, network=links, techniques={"T1055": "Injection"})
    bad = conclude(
        Target(A, "mail"), {"sha256": A}, [echo, *[Echo(f"y{i}", HIT, MALICIOUS, 1) for i in range(3)]], {}, book
    )
    driver = Finding(query=B, rating="suspicious", score=60, flags=["abusable"], hashes={"sha256": B})
    driver.families = [Family("Nope", 1.0, ["x"])]
    return [bad, driver]


def test_rules_hold_only_what_is_malicious(findings, tmp_path):
    text = {}
    for suffix in export.FORMATS:
        export.write(findings, tmp_path / f"r{suffix}")
        text[suffix] = (tmp_path / f"r{suffix}").read_text()
    for suffix in (".yar", ".sigma.yml", ".kql", ".spl", ".rules", ".txt"):
        assert "1=1" not in text[suffix]  # a hostile URL must not break out of its quotes
        assert B not in text[suffix] and "good.com" not in text[suffix], suffix
    assert f'hash.sha256(0, filesize) == "{A}"' in text[".yar"] and "rule hashbat_Emotet" in text[".yar"]
    assert text[".txt"].split() == [A, "45.9.148.3", "evil.com", "http://evil.com/a?x=1"]
    assert "alert ip $HOME_NET any -> 45.9.148.3 any" in text[".rules"] and 'content:".evil.com"' in text[".rules"]


def test_interchange_formats(findings, tmp_path):
    def load(suffix):
        export.write(findings, tmp_path / f"i{suffix}")
        return json.loads((tmp_path / f"i{suffix}").read_text())

    objects = load(".stix.json")["objects"]
    ids = {o["id"] for o in objects}
    assert {o["type"] for o in objects} == {"identity", "malware", "attack-pattern", "indicator", "relationship"}
    assert all(o[k] in ids for o in objects if o["type"] == "relationship" for k in ("source_ref", "target_ref"))
    assert not any("1=1" in o.get("pattern", "") for o in objects)
    attributes = load(".misp.json")["Event"]["Attribute"]
    assert {a["value"]: a["to_ids"] for a in attributes}[B] is False
    assert load(".layer.json")["techniques"][0]["techniqueID"] == "T1055"


def test_longest_suffix_wins(tmp_path):
    assert export.format_of(tmp_path / "a.stix.json") == ".stix.json" and export.format_of(tmp_path / "a.xml") is None


@pytest.fixture
def scored(monkeypatch, engine):
    """A CLI whose engine rates everything from a fixed list, and remembers what it was asked."""
    asked = []

    def check(self, target, progress=None):
        asked.append(target.value)
        finding = Finding(target.value, comment=target.comment, rating="malicious", score=len(asked) * 10)
        finding.kind = target.kind if target.is_host else "file"
        if target.value == A:
            finding.network = [{"kind": "c2", "value": "45.9.148.3:1"}]
        return finding

    monkeypatch.setattr(Engine, "check", check)
    monkeypatch.setattr(cli, "_engine", lambda args: engine)
    return asked


def test_append_skips_what_is_there_and_refuses_odd_columns(scored, tmp_path):
    out = tmp_path / "r.csv"
    assert cli.main([A, "-o", str(out), "--append"]) == 0
    assert cli.main([A, B, "-o", str(out), "--append"]) == 0
    assert scored == [A, B] and [r["query"] for r in csv.DictReader(out.open())] == [A, B]
    out.write_text("other,columns\n")
    assert cli.main([B, "-o", str(out), "--append"]) == 2 and out.read_text() == "other,columns\n"


def test_sort_limit_and_follow(scored, capsys):
    assert cli.main([B, "c3" * 32, A, "--json", "--sort", "score", "--limit", "2", "-j", "1"]) == 0
    assert [json.loads(line)["score"] for line in capsys.readouterr().out.splitlines()] == [20, 10]
    scored.clear()
    assert cli.main([A, "--json", "--follow"]) == 0 and scored == [A, "45.9.148.3"]


def test_only_hashes_are_checked_unless_asked_for_hosts(scored, tmp_path, capsys):
    (tmp_path / "log.txt").write_text(f"{A} talked to evil[.]com\n")
    cli.main(["-f", "log.txt", "--json"])
    assert scored == [A]
    scored.clear()
    cli.main(["hosts", "-f", "log.txt", "--json"])
    assert scored == ["evil.com"]
    assert cli.main(["evil.com"]) == 2 and "not a valid SHA-256" in capsys.readouterr().err
    assert cli.main(["hosts", A]) == 2 and "is a hash" in capsys.readouterr().err


def type_in(monkeypatch, *lines, pasted=()):
    """A terminal in which these lines are typed. `pasted` arrives together with the first."""
    asked, lines, pasted = [], iter(lines), [list(pasted)]
    monkeypatch.setattr("sys.stdin", type("Tty", (io.StringIO,), {"isatty": lambda self: True})())
    monkeypatch.setattr("rich.console.Console.input", lambda _, text, **__: asked.append(text) or next(lines))
    monkeypatch.setattr(cli, "_pasted", lambda: pasted.pop() if pasted else [])
    return asked


def test_prompt_session(scored, monkeypatch):
    type_in(monkeypatch, "not a hash", A, "evil.com", "quit")
    assert cli.main([]) == 0 and scored == [A]


def test_a_pasted_report_is_one_batch(scored, monkeypatch, capsys):
    type_in(monkeypatch, "Incident 7", "exit", pasted=["", f"dropper {A}", "then a call to evil.com", f"{B} second"])
    assert cli.main([]) == 0 and scored == [A, B]
    shown = capsys.readouterr()
    assert "1/2" in shown.out and "Try again" not in shown.err


def test_prompt_starts_empty_and_explains_invalid_hashes(scored, monkeypatch, capsys):
    asked = type_in(monkeypatch, "", A[:-1], "g" + A[1:], "hello", "exit")
    assert cli.main([]) == 0 and scored == [] and len(asked) == 5
    shown = capsys.readouterr()
    assert "1  Check a hash" in shown.out and "5  Exit" in shown.out and A not in shown.out
    said = " ".join(shown.err.split())
    assert f"That has {len(A) - 1} characters" in said and "it contains g" in said
    assert "not a valid SHA-256, SHA-1 or MD5 hash" in said and "listening" not in said


def test_prompt_options(scored, monkeypatch, tmp_path, capsys):
    (tmp_path / "log.txt").write_text(f"first {A}\nagain {A}\nthen {B}\n")
    ran = []
    monkeypatch.setattr(cli, "_serve", lambda args, *_: ran.append((args.host, args.port)) or 0)
    type_in(monkeypatch, "1", "2", "missing.txt", "2", f"'{tmp_path / 'log.txt'}'", "4", "3")
    assert cli.main([]) == 0 and scored == [A, B] and ran == [("127.0.0.1", 8338)]
    shown = capsys.readouterr()
    assert "Enter a SHA-256, SHA-1 or MD5 hash" in shown.out and "Cannot read missing.txt" in shown.err
    assert "Files" in shown.out
    type_in(monkeypatch, "5")
    assert cli.main([]) == 0 and scored == [A, B]


def test_watch_reports_only_changes(engine, monkeypatch):
    posted = []
    monkeypatch.setattr(Client, "request", lambda self, *a, **k: posted.append(k["json"]["text"]))
    monkeypatch.setattr(
        Engine, "check", lambda self, t, p=None: Finding(t.value, kind="domain", change="now known to x")
    )
    watch.run(engine, [Target("evil.com")], lambda f: None, every=300, once=True, webhook="https://hook.test")
    assert len(posted) == 1 and "evil[.]com" in posted[0]
    assert watch.period("6h") == 21600
    for wrong in ("0m", "soon", "5"):
        with pytest.raises(ValueError):
            watch.period(wrong)


def test_every_command_explains_itself(capsys):
    for command in cli.HANDLERS:
        with pytest.raises(SystemExit) as stop:
            cli.main([command, "--help"])
        assert stop.value.code == 0
