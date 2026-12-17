"""Local web interface and JSON API, on the standard library alone.

By default it listens on loopback only. On any other address every API call
needs the token printed at startup, because an open instance would let
strangers spend your API quota.
"""

from __future__ import annotations

import hmac
import io
import ipaddress
import json
import secrets
import threading
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from typing import Any
from urllib.parse import parse_qs, urlsplit

from rich.console import Console
from rich.text import Text

from . import __version__, art
from .engine import Engine, trails
from .export import FORMATS
from .models import Finding
from .targets import extract

MAX_BODY = 1_000_000
MAX_TARGETS = 500
KEPT = 2000  # findings held in memory so they can be exported
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
PAGES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
}


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Handler(BaseHTTPRequestHandler):
    engine: Engine
    token: str
    recent: dict[str, Finding]
    lock: threading.Lock
    server_version = "hashbat"
    sys_version = ""
    timeout = 30

    def log_message(self, *args: Any) -> None:
        """Stay quiet: access logs would record which indicators were looked up."""

    def _send(self, code: int, body: bytes, kind: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def handle_one_request(self) -> None:
        try:
            super().handle_one_request()
        except ConnectionError:  # the tab was closed before the answer was ready
            self.close_connection = True

    def _json(self, code: int, data: Any) -> None:
        self._send(code, json.dumps(data, ensure_ascii=False).encode(), "application/json; charset=utf-8")

    def _allowed(self) -> bool:
        if self.headers.get("Sec-Fetch-Site", "none") not in ("none", "same-origin"):
            return False  # another website trying to spend your quota
        if self.token:
            return hmac.compare_digest(self.headers.get("X-Hashbat-Token", "").encode(), self.token.encode())
        # Without a token, only answer to loopback names. This stops a web page
        # from reaching us through a DNS name it has re-pointed at 127.0.0.1.
        try:
            return _loopback(urlsplit(f"//{self.headers.get('Host', '')}").hostname or "")
        except ValueError:
            return False

    def do_GET(self) -> None:
        address = urlsplit(self.path)
        path = address.path
        if path in PAGES:
            name, kind = PAGES[path]
            return self._send(200, files("hashbat").joinpath("web", name).read_bytes(), kind)
        if path == "/logo.svg":
            return self._send(200, art.svg().encode(), "image/svg+xml")
        if not path.startswith("/api/"):
            return self._json(404, {"error": "not found"})
        if not self._allowed():
            return self._json(403, {"error": "missing or wrong token"})
        if path == "/api/sources":
            sides = (("files", self.engine.sources), ("hosts", self.engine.host_sources))
            rows = [
                {"name": s.name, "title": s.title, "about": s.about, "ready": s.ready, "side": side}
                for side, sources in sides
                for s in sources
            ]
            formats = [{"suffix": suffix, "about": about} for suffix, (_, about) in FORMATS.items()]
            return self._json(200, {"version": __version__, "sources": rows, "formats": formats})
        if path == "/api/check":
            asked = parse_qs(address.query).get("value", [""])[0]
            targets = list(extract([asked], hosts=True, sure=True))
            if len(targets) != 1:
                return self._json(400, {"error": "expected one hash, IP address, domain or URL"})
            finding = self.engine.check(targets[0])
            self._keep(finding)
            related = [{"value": t.value, "comment": t.comment} for t in trails(finding)]
            return self._json(200, {**finding.to_dict(), "trails": related})
        return self._json(404, {"error": "not found"})

    def _keep(self, finding: Finding) -> None:
        with self.lock:
            self.recent.pop(finding.query, None)
            self.recent[finding.query] = finding
            while len(self.recent) > KEPT:
                del self.recent[next(iter(self.recent))]

    def do_POST(self) -> None:
        """/api/extract finds indicators in text, /api/export writes checked ones in another format."""
        if not self._allowed():
            return self._json(403, {"error": "missing or wrong token"})
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            return self._json(413, {"error": "send at most 1 MB of text"})
        text = self.rfile.read(length).decode("utf-8", "replace")
        address = urlsplit(self.path)
        if address.path == "/api/export":
            return self._export(text)
        if address.path != "/api/extract":
            return self._json(404, {"error": "not found"})
        lines = text.splitlines()
        # A lone word is meant as an indicator, so take it literally.
        lone = len(text.split()) == 1
        targets = list(extract(lines, hosts=lone or "iocs" in parse_qs(address.query), sure=lone))
        return self._json(
            200,
            {
                "targets": [{"value": t.value, "comment": t.comment} for t in targets[:MAX_TARGETS]],
                "dropped": max(0, len(targets) - MAX_TARGETS),
            },
        )

    def _export(self, text: str) -> None:
        try:
            asked = json.loads(text)
            writer = FORMATS[asked["format"]][0]
            rows = [(str(row["value"]), str(row.get("comment", ""))) for row in asked["items"]]
        except (ValueError, KeyError, TypeError, AttributeError):
            return self._json(400, {"error": 'send {"format": ".csv", "items": [{"value": "…"}]}'})
        with self.lock:
            findings = [replace(self.recent[v], comment=c[:200]) for v, c in rows if v in self.recent]
        out = io.StringIO(newline="")
        writer(findings, out)
        return self._send(200, out.getvalue().encode(), "text/plain; charset=utf-8")


def make_server(engine: Engine, host: str, port: int, token: str = "") -> ThreadingHTTPServer:
    if not token and not _loopback(host):
        token = secrets.token_urlsafe(24)
    state = {"engine": engine, "recent": {}, "lock": threading.Lock()}
    server = ThreadingHTTPServer((host, port), type("BoundHandler", (Handler,), {**state, "token": token}))
    server.daemon_threads = True
    return server


def run(engine: Engine, host: str, port: int, out: Console) -> int:
    server = make_server(engine, host, port)
    token = server.RequestHandlerClass.token  # type: ignore[attr-defined]
    out.print(art.banner(__version__, f"{len(engine.active)} of {len(engine.names)} sources ready", out.width))
    url = f"http://{host}:{server.server_address[1]}/" + (f"#token={token}" if token else "")
    out.print(Text(f"  Open {url}\n  Press Ctrl-C to stop."), soft_wrap=True)
    if token:
        out.print(
            Text("  Traffic is plain HTTP. Put a TLS proxy in front of it on any shared network.", style="yellow")
        )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        engine.close()
    return 0
