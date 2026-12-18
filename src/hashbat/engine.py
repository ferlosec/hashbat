"""Asking every source at once, then asking again once we know more."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor, as_completed

from .cache import Cache
from .config import Config
from .exploits import CveBook
from .families import FamilyBook
from .keys import SERVICES, guard, redact, variable
from .keys import check as check_key
from .models import ERROR, HIT, LOCAL, MISS, NEUTRAL, SKIPPED, SUSPICIOUS, Echo, Finding
from .net import Client, KeyRejected, NotFound, QuotaReached, Resting, SourceError
from .sources import Source, build
from .sources.base import BAD_KEY, KEY_REJECTED, NO_KEY
from .targets import Target
from .verdict import conclude

Progress = Callable[[Target, Echo], None]
log = logging.getLogger("hashbat")


def local_echo(target: Target) -> Echo:
    """What we learned by reading the file ourselves, as if it were one more source."""
    facts = target.facts
    names = [target.comment.split(" in ")[0]] if target.comment else []
    headline = "; ".join(target.traits) or str(facts.get("file_type") or "nothing unusual")
    # Packers and odd sections are common in honest software, so this only nudges the score.
    return Echo(
        LOCAL, HIT, SUSPICIOUS if target.traits else NEUTRAL, min(0.6, 0.2 * len(target.traits)), headline,
        facts=dict(facts), hashes=dict(target.hashes), names=names,
    )  # fmt: skip


def _failed(source: Source, problem: str) -> Echo:
    return Echo(source.name, ERROR, headline=problem, advice=source.advise(problem))


class Engine:
    def __init__(
        self,
        config: Config,
        cache: Cache,
        *,
        only: Iterable[str] = (),
        skip: Iterable[str] = (),
        sources: list[Source] | None = None,
        book: FamilyBook | None = None,
        cves: CveBook | None = None,
        refresh: bool = False,
        wait_quota: bool = False,
        vt_wait_quota: bool = False,
    ) -> None:
        self.config = config
        self.client = Client(timeout=config.timeout, proxy=config.proxy, ca_bundle=config.ca_bundle)
        self.client.secrets = config.secrets()
        guard(*self.client.secrets)
        if sources is None:
            sources = build(config, self.client)
        only, skip = set(only), set(skip)
        if unknown := (only | skip) - {s.name for s in sources}:
            raise ValueError(f"unknown source: {', '.join(sorted(unknown))}")
        self.sources = [s for s in sources if (not only or s.name in only) and s.name not in skip]
        self.cache = cache
        self.refresh = refresh  # ignore cached answers but still store new ones
        self.notify: Callable[[str], None] = log.info  # for what the user should know while a run goes on
        for source in self.sources:
            source.patient = wait_quota or (vt_wait_quota and source.name == "virustotal")
            source.notify = self._say
        self._lock = threading.Lock()
        self.book = book or FamilyBook(self.client)
        self.cves = cves or CveBook(self.client)
        self._pool = ThreadPoolExecutor(max_workers=64, thread_name_prefix="echo")

    @property
    def names(self) -> dict[str, bool]:
        """Every distinct source name, and whether it is ready."""
        return {s.name: s.ready for s in self.sources}

    def readiness(self) -> str:
        """How many sources can answer, in words."""
        names = self.names
        mode = " (keyless mode)" if self.config.keyless else ""
        return f"{sum(names.values())} of {len(names)} file sources ready{mode}"

    @property
    def active(self) -> list[str]:
        return [name for name, ready in self.names.items() if ready]

    def _say(self, text: str) -> None:
        self.notify(redact(text))

    def key_problems(self) -> list[str]:
        """What to tell the user about keys that were left out because of their format."""
        out = {}
        for source in self.sources:
            if source.trouble == BAD_KEY:
                name = source.key_name
                where = variable(name) if self.config.origin(name) == "environment" else f"key '{name}'"
                problem = check_key(name, self.config.key(name))
                out[name] = (
                    f"{SERVICES[name].title} is off for this run: {where} has the wrong format, {problem}. "
                    f"Fix it with 'hashbat keys set {name}'."
                )
        return list(out.values())

    def _reject(self, source: Source) -> None:
        """The service turned our key down, so stop using it everywhere, and say so once."""
        with self._lock:
            if source.trouble:
                return
            for other in (*self.sources, source):
                if other is source or (other.key_name and other.key_name == source.key_name):
                    other.trouble = KEY_REJECTED
        service = SERVICES.get(source.key_name)
        fix = f" Replace it with 'hashbat keys set {source.key_name}'." if service else ""
        self._say(f"{service.title if service else source.title} rejected the key and is off for this run.{fix}")

    def waiting(self) -> str:
        """What the longest current wait is for, if it is worth showing."""
        queues = {id(s.pacer): (*s.pacer.waiting(), s.title) for s in self.sources}
        seconds, quota, title = max(queues.values(), default=(0, False, ""))
        if seconds < 1:
            return ""
        return f"{title} {'quota used up, trying again' if quota else 'rate limit, next request'} in {seconds:.0f} s"

    def close(self) -> None:
        self.client.stop.set()
        self._pool.shutdown(wait=True, cancel_futures=True)

    def ping(self, source: Source, kind: str, value: str) -> Echo:
        """Ask one source about one indicator. Never raises."""
        if not self.refresh and (stored := self.cache.get(source.name, value)):
            return stored
        while True:
            if source.trouble:
                return Echo(source.name, SKIPPED, headline=source.trouble)
            if source.resting:
                return _failed(source, source.resting)
            try:
                echo = source.lookup(kind, value)
                break
            except NotFound:
                echo = Echo(source.name, MISS)
                break
            except QuotaReached as exc:
                if source.patient:
                    source.back_off(exc)
                    continue
                source.resting = str(exc)
                return Echo(source.name, ERROR, headline=str(exc))
            except KeyRejected as exc:
                if source.key:
                    self._reject(source)
                    continue
                source.resting = str(exc)
                return Echo(source.name, ERROR, headline="wants a key now")
            except Resting as exc:
                source.resting = str(exc)
                return _failed(source, str(exc))
            except SourceError as exc:
                return _failed(source, str(exc))
            except Exception as exc:  # a changed API must cost us one source, not the run
                log.debug("%s reply could not be read", source.name, exc_info=True)
                return _failed(source, f"could not read the reply ({type(exc).__name__})")
        if echo.hashes.get(kind, value) != value:
            return _failed(source, "answered about a different file")
        self.cache.put(value, echo)
        return echo

    def check(self, target: Target, progress: Progress | None = None) -> Finding:
        """Full lookup for one file hash."""
        kind = target.kind
        if target.is_host or kind == "unknown":
            raise ValueError(f"hashbat checks file hashes only, not {target.value[:80]}")
        if target.hollow:
            finding = Finding(query=target.value, comment=target.comment)
            finding.kind = "file"
            finding.hashes = {kind: target.value}
            finding.summary = f"Not looked up: {target.hollow}."
            finding.flags = ["hollow"]
            return finding

        side = self.sources
        known = {kind: target.value, **target.hashes}
        echoes: dict[str, Echo] = {}
        waiting = [s for s in side if s.ready]
        # Given only an MD5, SHA-256-only sources must wait until another source
        # resolves it. Each pass asks everyone who can be asked now.
        while ready := [(s, choice) for s in waiting if (choice := s.pick(known))]:
            waiting = [s for s in waiting if not s.pick(known)]
            jobs: dict[Future[Echo], Source] = {self._pool.submit(self.ping, s, *choice): s for s, choice in ready}
            for job in as_completed(jobs):
                source = jobs[job]
                echoes[source.name] = job.result()
                if progress:
                    progress(target, echoes[source.name])
            for source, _ in ready:  # registry order, so the outcome does not depend on timing
                for found, value in echoes[source.name].hashes.items():
                    known.setdefault(found, value)
        for source in waiting:
            echoes[source.name] = Echo(source.name, SKIPPED, headline=f"needs a {source.accepts[0].upper()}")
        for source in side:
            if source.name not in echoes and not source.ready:
                echoes[source.name] = Echo(source.name, SKIPPED, headline=source.trouble or NO_KEY)
        ordered = [echoes[s.name] for s in side if s.name in echoes]
        if target.facts:
            ordered.insert(0, local_echo(target))
        finding = conclude(target, known, ordered, {s.name: s for s in side}, self.book, self.cves)
        finding.change = self.cache.remember(finding)
        return finding

    def sweep(self, targets: list[Target], *, width: int = 4, progress: Progress | None = None) -> Iterator[Finding]:
        """Check many indicators, a few at a time, yielding results in input order."""
        with ThreadPoolExecutor(max_workers=max(1, width), thread_name_prefix="target") as pool:
            jobs = [pool.submit(self.check, t, progress) for t in targets]
            try:
                for job in jobs:
                    yield job.result()
            finally:
                # Reached early on Ctrl-C or when the caller stops reading.
                if not all(job.done() for job in jobs):
                    self.client.stop.set()
                    for job in jobs:
                        job.cancel()
