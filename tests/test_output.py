import csv
import datetime as dt
import http.client
import io
import json
import os
import re
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlencode

import pytest
from rich.console import Console

from hashbat import art, cli, dates, export, render
from hashbat import server as server_module
from hashbat.cache import Cache
from hashbat.config import Config
from hashbat.engine import Engine
from hashbat.exploits import CveBook
from hashbat.models import HIT, MALICIOUS, Echo, Finding
from hashbat.net import Client, NotFound, Resting
from hashbat.server import make_server
from hashbat.targets import Target
from hashbat.verdict import conclude

MD5 = "84c82835a5d21bbcf75a61706d8ab549"
OTHER_MD5 = "db349b97c37d22f5ea1d1841e3c89eb4"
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
    assert len({len(row) for row in art.BAT}) == 1 and len(art.BAT) % 2 == 0
    assert all(row == row[::-1] for row in art.BAT)


def test_the_mark_is_the_bat_and_the_name_only():
    assert "#" not in "".join(art.BANNER) and "|_||_|" not in "\n".join(art.BANNER)
    assert "(o  o)" in art.BANNER[2] and max(map(len, art.BANNER)) + 2 == art.ART_WIDTH
    assert art.svg().count("<rect") == sum(row.count("#") + row.count("o") for row in art.BAT)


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
    assert call("GET", "/app.css")[0] == call("GET", "/logo.svg")[0] == 200 and call("GET", "/app.js")[0] == 404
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


def test_the_page_runs_no_script(serve):
    call = serve()
    status, page, headers = call("GET", "/")
    policy = headers["Content-Security-Policy"]
    assert status == 200 and b"<script" not in page.lower() and "script-src" not in policy
    assert "form-action 'self'" in policy and b'action="/check"' in page and b"></textarea>" in page
    web = Path(server_module.__file__).parent / "web"
    assert sorted(p.suffix for p in web.iterdir() if p.is_file()) == [".css", ".py", ".py"]


def test_the_page_checks_and_exports_through_forms(serve):
    call = serve()
    form = urlencode({"text": f"evil sample {MD5}\n<b>{OTHER_MD5}</b>"})
    status, page, headers = call("POST", "/check", form, Content_Type="application/x-www-form-urlencoded")
    text = page.decode()
    assert status == 200 and "Content-Length" not in headers  # streamed, card by card
    assert text.count('class="card"') == 2 and 'data-rating="malicious"' in text and "malicious 90" in text
    assert "evil sample" in text and "2 of 2 checked." in text and "<b>" not in text.split("<main>")[1].split("</p>")[0]
    assert 'action="/export"' in text and f'name="value" value="{MD5}"' in text
    nothing = call("POST", "/check", urlencode({"text": "hello"}))[1].decode()
    assert "not a valid SHA-256" in nothing and 'class="card"' not in nothing
    download = urlencode([("format", ".txt"), ("value", MD5), ("comment", "x"), ("value", "never-checked")])
    status, body, headers = call("POST", "/export", download)
    assert status == 200 and body.decode().split() == [MD5]
    assert headers["Content-Disposition"] == 'attachment; filename="hashbat.txt"'


def test_the_page_swaps_the_token_for_a_cookie(serve):
    call = serve("s3cret")
    status, page, _ = call("GET", "/")
    assert status == 403 and b"needs its token" in page and b"<textarea" not in page
    assert call("POST", "/check", urlencode({"text": MD5}))[0] == 403
    assert call("GET", "/?token=wrong")[0] == 403
    status, _, headers = call("GET", "/?token=s3cret")
    assert status == 303 and headers["Location"] == "/"
    cookie = headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert call("GET", "/", Cookie=cookie.split(";")[0])[0] == 200
    assert call("POST", "/check", urlencode({"text": MD5}), Cookie=cookie.split(";")[0])[0] == 200
    assert call("GET", "/", Cookie=cookie.split(";")[0], Sec_Fetch_Site="cross-site")[0] == 403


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
def test_lines_are_left_for_the_terminal_to_wrap(rich_finding, verbose):
    narrow = draw(rich_finding, 50, verbose=verbose)
    # The width changes nothing below the bar, so nothing was folded. The bar only says the same in fewer words.
    assert narrow.split("\n", 1)[1] == draw(rich_finding, 500, verbose=verbose).split("\n", 1)[1]
    assert narrow.startswith(" 1 / 1 > Suspicious  62  (2/2, medium)\n")
    for value in (SHA256, SHA1, MD5, *([DEFANGED] if verbose else []), render.defang(C2)):
        assert value in narrow


@pytest.mark.parametrize(
    "rating,colour",
    [
        ("malicious", "194;47;61"),
        ("suspicious", "245;184;61"),
        ("unknown", "86;200;216"),
        ("inconclusive", "86;200;216"),
        ("clean", "82;183;136"),
    ],
)
def test_the_bar_fills_the_terminal_and_names_the_rating(rich_finding, rating, colour):
    console = Console(file=io.StringIO(), width=50, force_terminal=True, color_system="truecolor")
    rich_finding.rating = rating
    render.card(console, rich_finding, 2, 2)
    bar = console.file.getvalue().splitlines()[0]
    text = re.sub(r"\x1b\[[0-9;]*m", "", bar)
    assert f"48;2;{colour}" in bar and len(text) == 50 and text.startswith(f" 2 / 2 > {rating.capitalize()}")


def test_tags_are_coloured_by_meaning(rich_finding):
    rich_finding.flags = ["signed", "revoked-cert"]
    rich_finding.facts = {"signer": "Microsoft Windows", "packer": "UPX 3.9"}
    rich_finding.tags = ["macros", "cve_2017_0147", "exploit-kit", "peexe"]
    tags = render._tags(rich_finding, None)
    styles = {tags.plain[s.start : s.end].strip(): s.style for s in tags.spans}
    tones = {"good": {"SIGNED", "MSSOFT"}, "bad": {"REVOKED", "CVE-2017-0147", "EXPLOIT"}, "odd": {"UPX", "MACROS"}}
    for tone, names in tones.items():
        assert {styles[name] for name in names} == {render.TAG[tone]}
    assert styles["PEEXE"] == render.PLAIN_TAG


class Tty(io.StringIO):
    def isatty(self):
        return True


ANSI = re.compile(r"\x1b\[[0-9;]*m")
KEYLESS = "8 of 24 file sources ready (keyless mode)"
CAPTION = [
    "  hashbat | online checker for file hashes",
    "  ping the dark, read the echoes",
    "  v0.1.0 | Benjamin Ferlauto",
    f"  [+] {KEYLESS}",
]


def show_banner(width, **options):
    console = Console(file=Tty(), width=width, force_terminal=True, color_system="truecolor", **options)
    art.show(console, "0.1.0", KEYLESS)
    return console.file.getvalue()


@pytest.fixture
def no_switches(monkeypatch):
    """Whatever the developer has set must not decide these tests."""
    for name in (
        "NO_COLOR",
        "HASHBAT_NO_BANNER",
        "FORCE_COLOR",
        "COLUMNS",
        *(k for k in os.environ if k.endswith("_KEY")),
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize("width", [50, 75, 76, 120])
def test_banner_is_pure_ascii(no_switches, width):
    text = ANSI.sub("", show_banner(width))
    assert text.strip() and all(ord(c) < 128 for c in text) and "\x1b" not in text


@pytest.mark.parametrize(
    "width,expected",
    [
        (120, [*art.BANNER, "", *CAPTION, ""]),
        (66, [*art.BANNER, "", *CAPTION, ""]),
        (65, [*CAPTION, ""]),
        (50, [*CAPTION, ""]),
        (49, []),
        (20, []),
    ],
)
def test_banner_fits_the_window(no_switches, width, expected):
    lines = ANSI.sub("", show_banner(width)).splitlines()
    assert lines == expected and all(len(line) <= width for line in lines)


def test_purple_is_the_interface_colour_and_verdicts_keep_theirs(stub_engine, monkeypatch):
    """Prompts, menu numbers and status marks are purple. Ratings keep red, amber, green and blue."""
    from hashbat import palette

    assert palette.ACCENT == "bold #a78bfa" and art.status("x").style == palette.ACCENT
    assert "#c22f3d" in palette.BAND["malicious"] and "#52b788" in palette.BAND["clean"]
    assert palette.STANCE == {
        "malicious": "#ff6b78",
        "suspicious": "#f5b83d",
        "benign": "#52b788",
        "neutral": "#8fb8de",
    }
    css = (Path(art.__file__).parent / "web" / "app.css").read_text()
    assert "--accent: #a78bfa" in css and "--malicious: #ff6b78" in css and "#f5b83d" not in css.split("--malicious")[0]


def test_banner_colours(no_switches, monkeypatch):
    console = Console()
    shown = art.banner("0.1.0", KEYLESS, 120)
    styles = {}
    for span in shown.spans:
        styles.setdefault(str(span.style), []).append(shown.plain[span.start : span.end])
    assert set(styles) == {"#a78bfa", "bold #a78bfa", "bold", "italic"}
    assert styles["bold #a78bfa"] == ["[+]"] and styles["#a78bfa"] == ["v0.1.0"] and styles["bold"] == ["hashbat"]
    art_end = sum(len(row) + 1 for row in art.BANNER)
    assert not [span for span in shown.spans if span.start < art_end]  # the art keeps the terminal's own colour
    assert all(console.get_style(style) for style in styles)
    monkeypatch.setenv("NO_COLOR", "1")
    assert "\x1b" not in show_banner(120) and "(o  o)" in show_banner(120)


def test_banner_can_be_turned_off(no_switches, stub_engine, monkeypatch):
    def run(*argv, stream=Tty):
        monkeypatch.setattr("sys.stdout", stream())
        monkeypatch.setenv("COLUMNS", "120")
        assert cli.main([MD5, *argv]) == 0
        return "ping the dark" in sys.stdout.getvalue()

    assert run()
    assert not run("--json") and not run("--no-banner") and not run(stream=io.StringIO)
    monkeypatch.setenv("FORCE_COLOR", "1")  # colours in a pipe are fine, a banner is not
    assert not run(stream=io.StringIO)
    monkeypatch.setenv("HASHBAT_NO_BANNER", "1")
    assert not run()


def test_keyless_mode_ends_with_the_first_key(no_switches, monkeypatch):
    def ready(config):
        return Engine(config, Cache(None)).readiness()

    assert re.fullmatch(r"\d+ of \d+ file sources ready \(keyless mode\)", ready(Config()))
    assert "keyless" not in ready(Config(keys={"otx": "k3y"}))
    assert "keyless" not in ready(Config(misp=[{"url": "https://misp.test", "key": "k3y"}]))
    monkeypatch.setenv("HASHBAT_OTX_KEY", "k3y")
    assert "keyless" not in ready(Config())


def test_every_claim_names_its_source(rich_finding):
    text = draw(rich_finding, 120, verbose=True)
    assert "FAMILY: WannaCryptor [filescan]" in text and "FILENAMES: WannaCry.exe [filescan]" in text
    assert "Lazarus Group, not observed, derived from the family: Malpedia links WannaCryptor" in text
    assert "named in reports on otx" in text and f"URL: {DEFANGED} [filescan]" in text
    assert f"SHA1: {SHA1}  MD5: {MD5} [filescan]" in text and "KNOWN_BY: 2/2 [filescan, otx]" in text
    assert "CVE-2017-0147 exploited by ransomware [CISA KEV]  from a tag on filescan" in text
    assert "CONTEXT: CVE-2017-0147 comes from a tag on filescan." in text and "Patch" not in text
    assert rich_finding.names == ["WannaCry.exe"] and rich_finding.urls == [URL]


MIRAI = "5bef35496fcbdbe841c82f4d1ab8b7c2"
MIRAI_SHA256 = "4186675cb6706f9d51167fb0f14cd3f8fcfb0065093f62b10a15f7d9a6c8d982"
MIRAI_SHA1 = "50049556b3406e07347411767d6d01a704b6fee6"
GAFGYT = "DDoS:Linux/Gafgyt.YA!MTB"


def pulse(number, name, families=(), count=100, **extra):
    return {
        "id": str(number),
        "name": name,
        "created": "2024-08-12T12:00:00",
        "tags": [],
        "indicator_count": count,
        "malware_families": [{"display_name": f} for f in families],
        "author": {"username": "someone"},
        **extra,
    }


def attack(number, name):
    return {"attack_ids": [{"id": number, "name": name}]}


PULSES = [
    pulse(
        1, "WannaCry Indicators", ["WannaCry"], 885, created="2017-05-12T15:56:40", adversary="Lazarus Group",
        author={"username": "AlienVault"}, **attack("T1003", "Credential Dumping"),
    ),
    pulse(2, "Broken Seal CVE-2017-0144 (Zeppelin)", ["Zeppelin"], **attack("T1055", "Process Injection")),
    pulse(3, "Botnet sweep", ["Mirai", GAFGYT], **attack("T1498", "Network Denial of Service")),
    *(pulse(n, f"IoT botnet {n}", ["Mirai"], **attack("T1498", "Network Denial of Service")) for n in range(4, 8)),
    *(pulse(n, f"Feed {n}") for n in range(8, 12)),
]  # fmt: skip


@pytest.fixture
def mirai(monkeypatch, book):
    """The real source classes, reading canned replies."""

    def reply(self, method, url, **_):
        if "otx" in url:
            return {"pulse_info": {"pulses": PULSES}}
        if "dns.google" in url:
            return {"Answer": [{"data": '"1752969600 54"'}]}
        if "hashlookup" in url:
            return {"KnownMalicious": "malshare.com", "MD5": MIRAI, "SHA-1": MIRAI_SHA1, "SHA-256": MIRAI_SHA256}
        if "maltiverse" in url:
            raise Resting("rate limit or quota reached")
        if "loldrivers" in url or "bootloaders" in url:
            return []
        raise NotFound

    monkeypatch.setattr(Client, "json", reply)
    engine = Engine(Config(), Cache(None), book=book, cves=CveBook(None, {}))
    yield engine.check(Target(MIRAI))
    engine.close()


def test_mirai_in_the_default_view(mirai, monkeypatch):
    monkeypatch.setenv("COLUMNS", "50")
    console = Console(file=io.StringIO())
    assert console.width == 50
    render.card(console, mirai, 2, 2)
    lines = console.file.getvalue().splitlines()
    links = "  ".join(list(mirai.pivots.values())[:4])
    assert lines == [
        " 2 / 2 > Malicious  81  (3/7, high)",
        f"HASH: {MIRAI}",
        f"SHA256: {MIRAI_SHA256}  SHA1: {MIRAI_SHA1} [hashlookup]",
        "FAMILY: Mirai [otx x5] weak",
        f"AV: {GAFGYT} [otx]",
        f"FIRST_SEEN: 2017-05-12 ({dates.age('2017-05-12')}) [otx]  LAST_SEEN: 2025-07-20 "
        f"({dates.age('2025-07-20')}) [cymru]  KNOWN_BY: 3/7 [otx, cymru, hashlookup]  AV: 54% [cymru]",
        "DETECTION: cymru: malicious, 54% AV detection rate  https://hash.cymru.com",
        "DETECTION: otx: malicious, 11 pulses (2 ignored as bulk or off-topic)  "
        f"https://otx.alienvault.com/indicator/file/{MIRAI}",
        f"DETECTION: hashlookup: suspicious, in the malshare.com collection  https://hashlookup.circl.lu/lookup/md5/{MIRAI}",
        "RESULT: 81 MALICIOUS  [cymru +37] [otx +30] [hashlookup +15]",
        f"LINKS: {links}",
        "[!] 11 OTX pulses mention this hash (campaign context, see -v) [otx]",
        "[x] maltiverse: rate limit, add a free key with 'hashbat init'",
        "",
    ]
    assert len([line for line in lines if line]) <= 15
    text = "\n".join(lines)
    assert not any(p["name"] in text for p in PULSES)
    assert not any(word in text for word in ("T1003", "T1498", "Lazarus", "CVE-", "WannaCry", "Zeppelin"))
    assert GAFGYT not in text.split("FAMILY:")[1].split("AV:")[0]
    assert draw(mirai, 50).split("\n", 1)[1] == draw(mirai, 500).split("\n", 1)[1]


def test_mirai_in_the_verbose_view(mirai):
    text = draw(mirai, 50, verbose=True)
    before, context = text.split("CAMPAIGN CONTEXT (from pulses, not file analysis)\n")
    assert "Botnet sweep" in context and "T1498 Network Denial of Service (otx)" in context
    assert "IGNORED: 2 of 11 pulses (1 bulk, 1 about another family)" in context
    assert "WHY: +37 cymru" in context and "ECHOES: " in context
    assert not any(word in text for word in ("T1003", "T1055", "WannaCry", "Zeppelin", "Lazarus", "CVE-2017"))
    assert "Botnet sweep" not in before and "T1498" not in before


def test_exports_keep_every_pulse_and_name_one_family(mirai, tmp_path):
    for suffix in (".json", ".csv", ".html", ".stix.json"):
        export.write([mirai], tmp_path / f"out{suffix}")
    (held,) = json.loads((tmp_path / "out.json").read_text())["findings"]
    (otx,) = (e for e in held["echoes"] if e["source"] == "otx")
    assert [p["title"] for p in otx["pulses"]] == [p["name"] for p in PULSES]
    assert len(held["ignored"]) == 2 and held["labels"] == [GAFGYT]
    row = next(csv.DictReader((tmp_path / "out.csv").open()))
    assert row["family"] == "Mirai" and row["techniques"] == "T1498"
    assert "Botnet sweep" in (tmp_path / "out.html").read_text()
    stix = {o.get("name") for o in json.loads((tmp_path / "out.stix.json").read_text())["objects"]}
    assert {"Mirai", "Network Denial of Service"} <= stix and "Credential Dumping" not in stix


def test_conflicting_families_are_not_shown_as_equals(book):
    both = {"title": "", "link": "l", "date": "", "indicators": 9, "families": ["Mirai", GAFGYT]}
    both |= {"techniques": {}, "adversary": "", "cves": []}
    found = conclude(Target(MD5), {"md5": MD5}, [Echo("otx", HIT, MALICIOUS, 1, pulses=[both])], {}, book)
    assert "FAMILY: Mirai [otx] weak  also: Gafgyt [otx] weak\n" in draw(found, 80)
    assert [f.conflicting for f in found.families] == [False, True]


@pytest.mark.parametrize(
    "first,expected",
    [
        ("2018-06-01", "8 years ago"),
        ("2026-10-18", "2 months ago"),
        ("2026-12-17", "1 day ago"),
        ("2026-12-18", "today"),
        ("week 49", ""),
    ],
)
def test_age(first, expected):
    assert dates.age(first, dt.date(2026, 12, 18)) == expected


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
    name = rich_finding.rating.capitalize()
    assert [line.split("  ")[0] for line in shown if name in line] == [f" {n} / 2 > {name}" for n in (1, 2)]


@pytest.mark.parametrize("options,shown", [([], True), (["--no-banner"], False), (["--json"], False)])
def test_banner_is_only_for_people_at_a_terminal(stub_engine, monkeypatch, capsys, options, shown):
    monkeypatch.setattr(Console, "is_terminal", property(lambda self: True))
    assert cli.main([MD5, *options]) == 0
    out = capsys.readouterr().out
    assert [text in out for text in ("[+]", "Processing 1 hash ...")] == [shown] * 2


def test_no_banner_without_a_terminal(stub_engine, capsys):
    assert cli.main([MD5]) == 0
    assert "[+]" not in capsys.readouterr().out
