import csv
import http.client
import io
import json
import threading

import pytest
from rich.console import Console

from hashbat import art, cli, export, render
from hashbat.cache import Cache
from hashbat.config import Config
from hashbat.engine import Engine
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
    lone = json.loads(call("POST", "/api/extract", "evil.com")[1])["targets"]
    assert lone == [{"value": "evil.com", "comment": ""}]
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
