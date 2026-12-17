"""HTTP with manners: per-source pacing, one retry, and errors that never leak keys."""

from __future__ import annotations

import logging
import threading
import time
from typing import Any
from urllib.parse import urlsplit

import requests

from . import __version__

USER_AGENT = f"hashbat/{__version__}"


log = logging.getLogger("hashbat")


class SourceError(Exception):
    """A source failed. The message is shown to the user, so keep secrets out of it."""


class NotFound(Exception):
    """The source answered that it does not know the hash."""


class Resting(SourceError):
    """The source told us to back off; it sits out the rest of the run."""


class Pacer:
    """Keeps at least `interval` seconds between calls, across threads."""

    def __init__(self, interval: float) -> None:
        self.interval = interval
        self._next = 0.0
        self._lock = threading.Lock()

    def wait(self, stop: threading.Event) -> None:
        if self.interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            slot = max(now, self._next)
            self._next = slot + self.interval
        if stop.wait(slot - now):
            raise SourceError("cancelled")


class Client:
    def __init__(self, *, timeout: float = 20, proxy: str = "", ca_bundle: str = "") -> None:
        self.timeout = timeout
        self.proxy = proxy
        self.ca_bundle = ca_bundle
        self.secrets: list[str] = []  # never to appear in the debug log
        self.stop = threading.Event()
        self._local = threading.local()

    @property
    def _session(self) -> requests.Session:
        session = getattr(self._local, "session", None)
        if session is None:
            session = requests.Session()
            session.headers["User-Agent"] = USER_AGENT
            if self.proxy:
                session.trust_env = False
                session.proxies = {"http": self.proxy, "https": self.proxy}
            self._local.session = session
        return session

    def request(
        self,
        method: str,
        url: str,
        *,
        pacer: Pacer | None = None,
        missing: tuple[int, ...] = (404,),
        verify: bool | str = True,
        timeout: float | None = None,
        follow: bool = False,
        **kwargs: Any,
    ) -> requests.Response:
        """Send one request.

        Redirects are refused unless `follow` is set: a custom API-key header
        would follow one to whatever host it names. URLs are kept out of error text because some
        services only accept their key as a query parameter.
        """
        if verify is True and self.ca_bundle:
            verify = self.ca_bundle
        for attempt in (1, 2):
            if pacer:
                pacer.wait(self.stop)
            if self.stop.is_set():
                raise SourceError("cancelled")
            try:
                reply = self._session.request(
                    method, url, timeout=timeout or self.timeout, verify=verify, allow_redirects=follow, **kwargs
                )
            except requests.exceptions.SSLError:
                raise SourceError("TLS certificate problem") from None
            except requests.exceptions.ProxyError:
                raise SourceError("proxy refused the connection") from None
            except requests.exceptions.Timeout:
                raise SourceError("timed out") from None
            except requests.exceptions.RequestException as exc:
                if attempt == 1:
                    continue
                raise SourceError(f"connection failed ({type(exc).__name__})") from None
            log.debug(
                "%s %s -> %s in %.1fs", method, self._loggable(url), reply.status_code, reply.elapsed.total_seconds()
            )
            if reply.status_code >= 500 and attempt == 1:
                self.stop.wait(1)
                continue
            return self._check(reply, missing)
        raise SourceError("connection failed")  # pragma: no cover - loop always returns or raises

    def _loggable(self, url: str) -> str:
        """The URL without its query string or any key that a service wants in the path."""
        text = urlsplit(url)._replace(query="", fragment="").geturl()
        for secret in filter(None, self.secrets):
            text = text.replace(secret, "***")
        return text

    @staticmethod
    def _check(reply: requests.Response, missing: tuple[int, ...]) -> requests.Response:
        code = reply.status_code
        if code in missing:
            raise NotFound
        if code == 429:
            raise Resting("rate limit or quota reached")
        if code == 401:
            raise Resting("API key rejected")
        if code == 403:
            raise Resting("access denied (key, plan or quota)")
        if 300 <= code < 400:
            raise SourceError("unexpected redirect, the API may have moved")
        if code == 400:
            raise SourceError("request refused, HTTP 400 (is the key complete?)")
        if code >= 400:
            raise SourceError(f"HTTP {code}")
        return reply

    def json(self, method: str, url: str, **kwargs: Any) -> Any:
        reply = self.request(method, url, **kwargs)
        try:
            return reply.json()
        except ValueError:
            raise SourceError("reply was not JSON") from None

    def download(self, method: str, url: str, *, limit: int, **kwargs: Any) -> bytes:
        """Fetch a body of at most `limit` bytes."""
        reply = self.request(method, url, stream=True, **kwargs)
        body = bytearray()
        try:
            with reply:
                for chunk in reply.iter_content(65536):
                    body += chunk
                    if len(body) > limit:
                        raise SourceError(f"larger than the {limit // 2**20} MB limit")
        except requests.exceptions.RequestException as exc:
            raise SourceError(f"download broke off ({type(exc).__name__})") from None
        return bytes(body)
