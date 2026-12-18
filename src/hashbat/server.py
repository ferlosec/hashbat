"""Local web interface and JSON API, on the standard library alone.

The page is plain HTML drawn here; no script runs in the browser. By default it
listens on loopback only. On any other address every request needs the token
printed at startup, because an open instance would let strangers spend your API
quota. The startup link carries the token once; the server swaps it for a
cookie that only this site can send.
"""

from __future__ import annotations

import hmac
import io
import ipaddress
import json
import secrets
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from typing import Any
from urllib.parse import parse_qs, urlsplit

from rich.console import Console
from rich.text import Text

from . import __version__, art, palette
from .engine import Engine
from .export import FORMATS
from .models import Finding
from .targets import complaint, extract
from .web import page

MAX_BODY = 1_000_000
MAX_TARGETS = 500
KEPT = 2000  # findings held in memory so they can be exported
AT_ONCE = 3  # hashes checked at the same time for the page
COOKIE = "hashbat_token"
HTML = "text/html; charset=utf-8"
CSP = (
    "default-src 'none'; style-src 'self'; img-src 'self' data:; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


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

    def _headers(self, code: int, kind: str, length: int | None, extra: dict[str, str] | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", kind)
        if length is not None:
            self.send_header("Content-Length", str(length))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()

    def _send(self, code: int, body: bytes, kind: str, extra: dict[str, str] | None = None) -> None:
        self._headers(code, kind, len(body), extra)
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
            given = self.headers.get("X-Hashbat-Token", "") or self._cookie()
            return hmac.compare_digest(given.encode(), self.token.encode())
        # Without a token, only answer to loopback names. This stops a web page
        # from reaching us through a DNS name it has re-pointed at 127.0.0.1.
        try:
            return _loopback(urlsplit(f"//{self.headers.get('Host', '')}").hostname or "")
        except ValueError:
            return False

    def _cookie(self) -> str:
        jar = SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except Exception:  # a malformed cookie header is no token
            return ""
        return jar[COOKIE].value if COOKIE in jar else ""

    def _ready(self) -> str:
        return f"{sum(s.ready for s in self.engine.sources)} of {len(self.engine.sources)} sources ready"

    def _page(self, code: int = 200, status: str = "", locked: bool = False) -> None:
        body = page.top(self._ready(), status=status, locked=locked) + page.bottom(self.engine.sources)
        self._send(code, body.encode(), HTML)

    def do_GET(self) -> None:
        address = urlsplit(self.path)
        path = address.path
        if path == "/":
            given = parse_qs(address.query).get("token", [""])[0]
            if self.token and given and hmac.compare_digest(given.encode(), self.token.encode()):
                # Swap the token in the link for a cookie, and drop it from the address bar.
                cookie = f"{COOKIE}={self.token}; Path=/; HttpOnly; SameSite=Strict"
                return self._send(303, b"", HTML, {"Location": "/", "Set-Cookie": cookie})
            return self._page() if self._allowed() else self._page(403, locked=True)
        if path == "/app.css":
            return self._send(200, files("hashbat").joinpath("web", "app.css").read_bytes(), "text/css; charset=utf-8")
        if path == "/logo.svg":
            return self._send(200, art.svg().encode(), "image/svg+xml")
        if not path.startswith("/api/"):
            return self._json(404, {"error": "not found"})
        if not self._allowed():
            return self._json(403, {"error": "missing or wrong token"})
        if path == "/api/sources":
            rows = [{"name": s.name, "title": s.title, "about": s.about, "ready": s.ready} for s in self.engine.sources]
            formats = [{"suffix": suffix, "about": about} for suffix, (_, about) in FORMATS.items()]
            return self._json(200, {"version": __version__, "sources": rows, "formats": formats})
        if path == "/api/check":
            asked = parse_qs(address.query).get("value", [""])[0]
            targets = list(extract([asked]))
            if len(targets) != 1:
                return self._json(400, {"error": "expected one SHA-256, SHA-1 or MD5 hash"})
            finding = self.engine.check(targets[0])
            self._keep(finding)
            return self._json(200, finding.to_dict())
        return self._json(404, {"error": "not found"})

    def _keep(self, finding: Finding) -> None:
        with self.lock:
            self.recent.pop(finding.query, None)
            self.recent[finding.query] = finding
            while len(self.recent) > KEPT:
                del self.recent[next(iter(self.recent))]

    def do_POST(self) -> None:
        """/check and /export serve the page; /api/extract and /api/export are the JSON API."""
        if not self._allowed():
            if urlsplit(self.path).path in ("/check", "/export"):
                return self._page(403, locked=True)
            return self._json(403, {"error": "missing or wrong token"})
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            return self._json(413, {"error": "send at most 1 MB of text"})
        text = self.rfile.read(length).decode("utf-8", "replace")
        address = urlsplit(self.path)
        if address.path == "/check":
            return self._check(parse_qs(text).get("text", [""])[0])
        if address.path == "/export":
            form = parse_qs(text, keep_blank_values=True)
            values, comments = form.get("value", []), form.get("comment", [])
            rows = [{"value": v, "comment": comments[n] if n < len(comments) else ""} for n, v in enumerate(values)]
            return self._export(json.dumps({"format": form.get("format", [""])[0], "items": rows}), download=True)
        if address.path == "/api/export":
            return self._export(text)
        if address.path != "/api/extract":
            return self._json(404, {"error": "not found"})
        targets = list(extract(text.splitlines()))
        problem = complaint(text) if len(text.split()) == 1 else "no SHA-256, SHA-1 or MD5 hash in that text."
        return self._json(
            200,
            {
                "targets": [{"value": t.value, "comment": t.comment} for t in targets[:MAX_TARGETS]],
                "dropped": max(0, len(targets) - MAX_TARGETS),
                "problem": "" if targets else problem[0].upper() + problem[1:],
            },
        )

    def _check(self, text: str) -> None:
        """Check what was pasted and send each card as soon as it, and those before it, are ready."""
        targets = list(extract(text.splitlines()))
        if not targets:
            problem = complaint(text) if len(text.split()) == 1 else "no SHA-256, SHA-1 or MD5 hash in that text."
            return self._page(status=problem[0].upper() + problem[1:] if problem else "")
        dropped, targets = max(0, len(targets) - MAX_TARGETS), targets[:MAX_TARGETS]
        titles = {s.name: s.title for s in self.engine.sources}
        # No length up front: the page streams, and the connection closes when it is done.
        self._headers(200, HTML, None)
        self.close_connection = True
        noun = "hash" if len(targets) == 1 else "hashes"
        self._write(page.top(self._ready(), status=f"Checking {len(targets)} {noun}…") + page.key())
        done, failures = [], 0
        with ThreadPoolExecutor(max_workers=AT_ONCE, thread_name_prefix="page") as pool:
            jobs = [pool.submit(self.engine.check, target) for target in targets]
            for target, job in zip(targets, jobs, strict=True):
                try:
                    finding = replace(job.result(), comment=target.comment)
                except Exception as exc:  # one failed lookup must not end the page
                    failures += 1
                    self._write(page.failed_card(target.value, target.comment, str(exc) or type(exc).__name__))
                    continue
                self._keep(finding)
                done.append(finding)
                self._write(page.card(finding.to_dict(), titles, open_=len(targets) == 1))
        summary = f"{len(done) + failures} of {len(targets)} checked" + (f", {failures} failed" if failures else "")
        if dropped:
            summary += f". {dropped} more were left out; use the command line for big batches"
        tail = f'</section>\n<p class="status done" role="status">{page.t(summary)}.</p>\n'
        if done:
            tail += page.export_form([(f.query, f.comment) for f in done], FORMATS)
        self._write(tail + page.bottom(self.engine.sources))

    def _write(self, html: str) -> None:
        try:
            self.wfile.write(html.encode())
            self.wfile.flush()
        except ConnectionError:  # the tab was closed; the lookups still finish and are cached
            pass

    def _export(self, text: str, *, download: bool = False) -> None:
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
        extra = {"Content-Disposition": f'attachment; filename="hashbat{asked["format"]}"'} if download else None
        return self._send(200, out.getvalue().encode(), "text/plain; charset=utf-8", extra)


def make_server(engine: Engine, host: str, port: int, token: str = "") -> ThreadingHTTPServer:
    if not token and not _loopback(host):
        token = secrets.token_urlsafe(24)
    state = {"engine": engine, "recent": {}, "lock": threading.Lock()}
    server = ThreadingHTTPServer((host, port), type("BoundHandler", (Handler,), {**state, "token": token}))
    server.daemon_threads = True
    return server


def run(engine: Engine, host: str, port: int, out: Console, *, banner: bool = True) -> int:
    server = make_server(engine, host, port)
    token = server.RequestHandlerClass.token  # type: ignore[attr-defined]
    if banner:
        art.show(out, __version__, engine.readiness())
    url = f"http://{host}:{server.server_address[1]}/" + (f"?token={token}" if token else "")
    out.print(Text(f"  Open {url}\n  Press Ctrl-C to stop."), soft_wrap=True)
    if token:
        out.print(
            Text("  Traffic is plain HTTP. Put a TLS proxy in front of it on any shared network.", style=palette.WARN)
        )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        engine.close()
    return 0
