import csv
import http.client
import io
import json
import re
import threading
import time

import pytest
from rich.console import Console

from hashbat import art, cli, dates, export, render
from hashbat.cache import Cache
from hashbat.config import Config
from hashbat.engine import Engine
from hashbat.exploits import CveBook
from hashbat.models import HIT, MALICIOUS, Echo, Finding
from hashbat.server import make_server
from hashbat.targets import Target
from hashbat.verdict import conclude

MD5 = "84c82835a5d21bbcf75a61706d8ab549"
HOSTILE = '=cmd|"/c calc"!A1\x1b[2J\u202e[red]<b>'


@pytest.fixture
def finding(book):
    echo = Echo(
        "otx",
        HIT,
        MALICIOUS,
        1,
        headline=HOSTILE,
        names=[HOSTILE],
        families={"Emotet": 1},
        network=[{"kind": "c2", "value": "http://evil.test/a.php"}],
    )
    return conclude(Target(MD5, HOSTILE), {"md5": MD5}, [echo], {}, book)


def test_remote_text_cannot_drive_the_terminal(finding):
    console = Console(file=io.StringIO(), width=120, force_terminal=False)
    render.card(console, finding, 1, 1, verbose=True)
    text = console.file.getvalue()
    assert "\x1b" not in text and "\u202e" not in text and "[red]" in text
    assert "hxxp://evil[.]test/a.php" in text


def test_every_format_survives_hostile_text(finding, tmp_path):
    for suffix in export.FORMATS:
        export.write([finding], tmp_path / f"out{suffix}")
    row = next(csv.DictReader((tmp_path / "out.csv").open()))
    assert row["family"] == "Emotet" and row["names"].startswith("'=") and row["comment"].startswith("'=")
    assert json.loads((tmp_path / "out.json").read_text())["findings"][0]["query"] == MD5
    assert "\\<b\\>" in (tmp_path / "out.md").read_text()


def test_defang_and_size():
    assert render.defang("1.2.3.4:443") == "1[.]2[.]3[.]4:443"
    assert render.size(3514368) == "3.4 MB" and render.size(12) == "12 bytes"


def test_sprites_are_rectangular():
    for sprite in (art.HASH, art.BAT):
        assert len({len(row) for row in sprite}) == 1 and len(sprite) % 2 == 0
    assert all(row == row[::-1] for row in art.BAT)


@pytest.fixture
def stub_engine(monkeypatch, finding):
    engine = Engine(Config(), Cache(None), sources=[])
    monkeypatch.setattr(Engine, "active", property(lambda self: [object()]))
    monkeypatch.setattr(
        Engine, "check", lambda self, target, progress=None: Finding(target.value, rating="malicious", score=90)
    )
    monkeypatch.setattr(cli, "_engine", lambda args: engine)
    return engine


def test_cli(stub_engine, capsys, tmp_path, monkeypatch):
    assert cli.main([MD5, "--json", "--fail-on", "suspicious"]) == 3
    assert json.loads(capsys.readouterr().out)["score"] == 90
    assert cli.main(["nothing here"]) == 2
    assert cli.main([MD5, "-o", "report.docx"]) == 2
    assert cli.main(["-f", "missing.txt"]) == 2
    monkeypatch.setattr("sys.stdin", io.StringIO(f"log line {MD5}"))
    assert cli.main(["-o", str(tmp_path / "r.json")]) == 0 and (tmp_path / "r.json").exists()


@pytest.fixture
def serve(stub_engine):
    running = []

    def start(token=""):
        server = make_server(stub_engine, "127.0.0.1", 0, token)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        running.append(server)

        def call(method, path, body=None, **headers):
            connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
            connection.request(method, path, body, {k.replace("_", "-"): v for k, v in headers.items()})
            reply = connection.getresponse()
            return reply.status, reply.read(), reply.headers

        return call

    yield start
    for server in running:
        server.shutdown()
        server.server_close()


def test_server(serve):
    call = serve()
    status, page, headers = call("GET", "/")
    assert status == 200 and b"hashbat" in page and "default-src 'none'" in headers["Content-Security-Policy"]
    assert call("GET", "/app.js")[0] == call("GET", "/app.css")[0] == call("GET", "/logo.svg")[0] == 200
    assert json.loads(call("GET", f"/api/check?value={MD5}")[1])["score"] == 90
    assert call("GET", "/api/check?value=xyz")[0] == 400 and call("GET", "/../config.py")[0] == 404
    assert json.loads(call("POST", "/api/extract", f"a {MD5}")[1])["targets"] == [{"value": MD5, "comment": "a"}]
    host = json.loads(call("POST", "/api/extract", "evil.com")[1])
    assert host["targets"] == [] and "not a valid SHA-256" in host["problem"]
    assert call("GET", "/api/check?value=evil.com")[0] == 400
    assert "has 31 characters" in json.loads(call("POST", "/api/extract", MD5[:-1])[1])["problem"]
    body = json.dumps({"format": ".txt", "items": [{"value": MD5}, {"value": "never-checked"}]})
    assert call("POST", "/api/export", body)[1].decode().split() == [MD5]
    assert call("POST", "/api/export", "{}")[0] == 400
    assert call("GET", "/api/sources", Sec_Fetch_Site="cross-site")[0] == 403


def test_server_refuses_rebinding_and_missing_tokens(serve):
    assert serve()("GET", "/api/sources", Host="evil.test")[0] == 403
    call = serve("s3cret")
    assert call("GET", "/api/sources")[0] == 403
    assert call("GET", "/api/sources", X_Hashbat_Token="s3cret")[0] == 200


def test_public_address_always_gets_a_token(stub_engine):
    server = make_server(stub_engine, "0.0.0.0", 0)
    assert len(server.RequestHandlerClass.token) > 20
    server.server_close()


SHA256 = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"
SHA1 = "5ff465afaabcbf0150d1a3ab2c2e74f3a4426467"
URL = "https://raw.example-host.com/some/really/quite/long/path/to/refs/heads/main/WannaCry.EXE"
DEFANGED = "hxxps://raw[.]example-host[.]com/some/really/quite/long/path/to/refs/heads/main/WannaCry.EXE"
C2 = "a" * 50 + ".example-c2.com"


@pytest.fixture
def rich_finding(book):
    """A finding with every kind of long value, from two mocked sources."""
    scan = Echo(
        "filescan", HIT, MALICIOUS, 0.9, "malicious, 2 reports", families={"WannaCry": 1},
        names=["WannaCry.exe", URL], tags=["peexe", "CVE-2017-0147"], cves=["CVE-2017-0147"],
        hashes={"sha1": SHA1}, network=[{"kind": "c2", "value": C2}], last_seen="2026-12-10",
    )  # fmt: skip
    pulses = Echo(
        "otx", HIT, MALICIOUS, 0.6, "2 pulses", actors=["Lazarus Group"], first_seen="2024-12-19",
        reports=[
            {"title": "InQuest - 03-09-2025", "link": "https://otx.test/1", "date": "2025-09-04"},
            {"title": "InQuest - 06-03-2025", "link": "https://otx.test/2", "date": "2025-03-07"},
            {"title": "Campaign of 05-04-2025", "link": "https://otx.test/3"},
            {"title": "WannaCry again", "link": "https://otx.test/4", "date": "2026-11-01"},
        ],
    )  # fmt: skip
    kev = CveBook(None, {"CVE-2017-0147": {"name": "SMB leak", "added": "", "ransomware": True}})
    hashes = {"sha256": SHA256, "sha1": SHA1, "md5": MD5}
    return conclude(Target(SHA256), hashes, [scan, pulses, Echo("cymru", "error", headline="timed out")], {}, book, kev)


def draw(finding, width, **options):
    console = Console(file=io.StringIO(), width=width, force_terminal=False)
    render.card(console, finding, 1, 1, **options)
    return console.file.getvalue()


@pytest.mark.parametrize("verbose", [False, True])
@pytest.mark.parametrize("width", [50, 80, 120])
def test_indicators_are_never_split(rich_finding, width, verbose):
    lines = draw(rich_finding, width, verbose=verbose).splitlines()
    for value in (SHA256, SHA1, MD5, DEFANGED, render.defang(C2)):
        assert any(value in line for line in lines), value
    # Only a line holding one unbreakable value may be wider than the window, and it starts at the edge.
    for line in lines:
        assert len(line.rstrip()) <= width or (" " not in line and line[0] != " "), line


def test_wide_windows_keep_label_and_hash_together(rich_finding):
    assert f"      hash  {SHA256}" in draw(rich_finding, 80)
    assert f"      hash\n{SHA256}\n" in draw(rich_finding, 50).replace("  \n", "\n")


def test_flags_that_do_not_fit_the_band_get_their_own_row(rich_finding):
    rich_finding.flags = ["abusable", "byovd", "contested"]
    narrow = draw(rich_finding, 50)
    assert "flags  legitimate but abusable" in narrow and "CONTESTED" in narrow
    assert "CONTESTED" in draw(rich_finding, 120).splitlines()[0]


@pytest.mark.parametrize("width", [20, 40, 50, 80, 120])
def test_banner_never_wraps_and_keeps_its_caption_below_the_art(width):
    console = Console(file=io.StringIO(), width=width, force_terminal=False)
    console.print(art.banner("0.1.0", "someone", width))
    lines = console.file.getvalue().splitlines()
    assert all(len(line.rstrip()) <= width for line in lines) and any("hashbat 0.1.0" in line for line in lines)
    drawn = [n for n, line in enumerate(lines) if set(line) & set("█▀▄")]
    assert [line.strip() for n, line in enumerate(lines) if line.strip() and n not in drawn] == [
        "hashbat 0.1.0",
        "by someone",
    ]
    assert bool(drawn) == (width >= 39)
    assert not any(c.isalpha() for n in drawn for c in lines[n])


def test_every_claim_names_its_source(rich_finding):
    text = " ".join(draw(rich_finding, 120).split())
    assert "family WannaCryptor named by filescan" in text
    assert "Lazarus Group not observed, derived from the family: Malpedia links WannaCryptor" in text
    assert "named in reports on otx" in text
    assert "CVE-2017-0147 exploited by ransomware [CISA KEV] from a tag on filescan" in text
    assert "context CVE-2017-0147 comes from a tag on filescan." in text and "Patch" not in text
    assert "names WannaCry.exe [filescan]" in text and f"urls {DEFANGED} [filescan]" in text
    assert "seen 2024-12-19 to 2026-12-10 [otx, filescan]" in text
    assert rich_finding.names == ["WannaCry.exe"] and rich_finding.urls == [URL]


def test_reports_are_dated_and_newest_first(rich_finding):
    assert [r["title"] for r in rich_finding.reports] == [
        "WannaCry again",
        "InQuest - 2025-09-03",
        "InQuest - 2025-03-06",
        "Campaign of 05-04-2025",  # nothing says which is the month, so it stays as written
    ]


@pytest.mark.parametrize(
    "raw,near,expected",
    [
        ("on 25-12-2025", "", "on 2025-12-25"),
        ("on 12/25/2025", "", "on 2025-12-25"),
        ("on 2025/3/6", "", "on 2025-03-06"),
        ("Nov 14, 2026 and 3 December 2026", "", "2026-11-14 and 2026-12-03"),
        ("03-09-2025", "", "03-09-2025"),
        ("03-09-2025", "2025-03-10", "2025-03-09"),
        ("31-31-2025, v1.2.2024.1 and 2025-09-03", "", "31-31-2025, v1.2.2024.1 and 2025-09-03"),
    ],
)
def test_dates_become_iso_or_stay_as_they_are(raw, near, expected):
    assert dates.iso_dates(raw, near) == expected


def test_an_unreadable_date_is_shown_raw_but_never_wins_over_a_real_one(book):
    odd = Echo("a", HIT, MALICIOUS, 1, last_seen=dates.seen("week 49 of 2026"))
    assert conclude(Target(MD5), {}, [odd], {}, book).last_seen == "week 49 of 2026"
    real = Echo("b", HIT, MALICIOUS, 1, last_seen=dates.seen("Mon, 28 Dec 2020 09:45:12 GMT"))
    assert conclude(Target(MD5), {}, [odd, real], {}, book).last_seen == "2020-12-28"


def screen(stream):
    """What a terminal would show: enough of VT100 for a spinner."""
    lines, row, column = [""], 0, 0
    for token in re.findall(r"\x1b\[[0-9;?]*[A-Za-z]|[\r\n]|[^\x1b\r\n]+", stream):
        if token == "\r":
            column = 0
        elif token == "\n":
            row, column = row + 1, 0
            lines += [""] * (row + 1 - len(lines))
        elif token.startswith("\x1b["):
            if token == "\x1b[2K":
                lines[row] = ""
            elif token[-1] == "A":
                row -= int(token[2:-1] or 1)
        else:
            lines[row] = lines[row][:column].ljust(column) + token + lines[row][column + len(token) :]
            column += len(token)
    return lines


@pytest.mark.parametrize("width", [50, 80, 120])
def test_progress_is_gone_before_results_appear(monkeypatch, rich_finding, width):
    stream = io.StringIO()  # one terminal, written to by both stdout and stderr

    def check(self, target, progress=None):
        for echo in rich_finding.echoes:
            progress(target, echo)
            time.sleep(0.1)  # long enough for the spinner to be drawn
        return rich_finding

    monkeypatch.setattr(Engine, "check", check)
    monkeypatch.setattr(Engine, "active", property(lambda self: ["mock"]))
    monkeypatch.setattr(cli, "_engine", lambda args: Engine(Config(), Cache(None), sources=[]))
    args = cli._parser().parse_args(["check", SHA256, MD5])
    out, err = (Console(file=stream, width=width, force_terminal=True, color_system=None) for _ in range(2))
    assert cli._check(args, out, err) == 0
    assert "listening…" in stream.getvalue()  # it was there
    shown = screen(stream.getvalue())
    assert not any("listening" in line for line in shown)  # and it is gone
    bands = [line[:17].rstrip() for line in shown if rich_finding.rating.upper() in line]
    assert bands == [f" {n}/2  {rich_finding.rating.upper()}" for n in (1, 2)]
