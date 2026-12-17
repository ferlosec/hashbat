"""Asking every source at once, then asking again once we know more."""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from dataclasses import replace

from .cache import Cache
from .config import Config
from .exploits import CveBook
from .families import FamilyBook
from .models import BENIGN, ERROR, HIT, LOCAL, MISS, NEUTRAL, SKIPPED, SUSPICIOUS, Echo, Finding
from .net import Client, NotFound, Resting, SourceError
from .sources import Source, build
from .sources.hosts import usable
from .targets import HOST_KINDS, Target, classify
from .verdict import conclude

Progress = Callable[[Target, Echo], None]
QUOTA_NAP = 600  # seconds between retries when told to wait for quota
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


def about_host(echo: Echo) -> Echo:
    """Tone down an answer about a URL's host when the question was the URL itself."""
    if echo.state != HIT:
        return echo
    # A popular site can serve one bad file, and a bad site's other pages are not proof either.
    stance = NEUTRAL if echo.stance == BENIGN else echo.stance
    flags = [f for f in echo.flags if f not in ("popular", "known-service")]
    return replace(
        echo, stance=stance, confidence=echo.confidence * 0.6, headline=f"host: {echo.headline}", flags=flags
    )


class Engine:
    def __init__(
        self,
        config: Config,
        cache: Cache,
        *,
        only: Iterable[str] = (),
        skip: Iterable[str] = (),
        sources: list[Source] | None = None,
        host_sources: list[Source] | None = None,
        book: FamilyBook | None = None,
        cves: CveBook | None = None,
        refresh: bool = False,
        wait_quota: bool = False,
    ) -> None:
        self.config = config
        self.client = Client(timeout=config.timeout, proxy=config.proxy, ca_bundle=config.ca_bundle)
        self.client.secrets = list(config.keys.values())
        if sources is None and host_sources is None:
            sources, host_sources = build(config, self.client)
        only, skip = set(only), set(skip)
        if unknown := (only | skip) - {s.name for s in [*(sources or []), *(host_sources or [])]}:
            raise ValueError(f"unknown source: {', '.join(sorted(unknown))}")
        self.sources, self.host_sources = (
            [s for s in side or [] if (not only or s.name in only) and s.name not in skip]
            for side in (sources, host_sources)
        )
        self.cache = cache
        self.refresh = refresh  # ignore cached answers but still store new ones
        self.wait_quota = wait_quota
        self.book = book or FamilyBook(self.client)
        self.cves = cves or CveBook(self.client)
        self._pool = ThreadPoolExecutor(max_workers=64, thread_name_prefix="echo")

    @property
    def names(self) -> dict[str, bool]:
        """Every distinct source name, and whether it is ready."""
        return {s.name: s.ready for s in [*self.sources, *self.host_sources]}

    def side(self, hosts: bool) -> dict[str, bool]:
        """The sources for files or for hosts, and whether each is ready."""
        return {s.name: s.ready for s in (self.host_sources if hosts else self.sources)}

    @property
    def active(self) -> list[str]:
        return [name for name, ready in self.names.items() if ready]

    def close(self) -> None:
        self.client.stop.set()
        self._pool.shutdown(wait=True, cancel_futures=True)

    def ping(self, source: Source, kind: str, value: str) -> Echo:
        """Ask one source about one indicator. Never raises."""
        if not self.refresh and (stored := self.cache.get(source.name, value)):
            return stored
        while True:
            if source.resting:
                return Echo(source.name, ERROR, headline=source.resting)
            try:
                echo = source.lookup(kind, value)
                break
            except NotFound:
                echo = Echo(source.name, MISS)
                break
            except Resting as exc:
                if self.wait_quota and "quota" in str(exc) and "denied" not in str(exc):
                    log.info("%s is out of quota, trying again in %d minutes", source.name, QUOTA_NAP // 60)
                    if not self.client.stop.wait(QUOTA_NAP):
                        continue
                source.resting = str(exc)
                return Echo(source.name, ERROR, headline=str(exc))
            except SourceError as exc:
                return Echo(source.name, ERROR, headline=str(exc))
            except Exception as exc:  # a changed API must cost us one source, not the run
                log.debug("%s reply could not be read", source.name, exc_info=True)
                return Echo(source.name, ERROR, headline=f"could not read the reply ({type(exc).__name__})")
        if echo.hashes.get(kind, value) != value:
            return Echo(source.name, ERROR, headline="answered about a different file")
        self.cache.put(value, echo)
        return echo

    def check(self, target: Target, progress: Progress | None = None) -> Finding:
        """Full lookup for one indicator."""
        kind = target.kind
        if target.hollow:
            finding = Finding(query=target.value, comment=target.comment)
            finding.kind = kind if target.is_host else "file"
            finding.hashes = {} if target.is_host else {kind: target.value}
            finding.summary = f"Not looked up: {target.hollow}."
            finding.flags = ["hollow"]
            return finding

        side = self.host_sources if target.is_host else self.sources
        known = usable(kind, target.value) if target.is_host else {kind: target.value, **target.hashes}
        echoes: dict[str, Echo] = {}
        waiting = [s for s in side if s.ready]
        # Given only an MD5, SHA-256-only sources must wait until another source
        # resolves it. Each pass asks everyone who can be asked now.
        while ready := [(s, choice) for s in waiting if (choice := s.pick(known))]:
            waiting = [s for s in waiting if not s.pick(known)]
            jobs: dict[Future[Echo], tuple[Source, str]] = {
                self._pool.submit(self.ping, s, *choice): (s, choice[0]) for s, choice in ready
            }
            for job in as_completed(jobs):
                source, asked = jobs[job]
                echo = job.result()
                if kind == "url" and asked != "url":
                    echo = about_host(echo)
                echoes[source.name] = echo
                if progress:
                    progress(target, echo)
            if not target.is_host:
                for source, _ in ready:  # registry order, so the outcome does not depend on timing
                    for found, value in echoes[source.name].hashes.items():
                        known.setdefault(found, value)
        if not target.is_host:
            for source in waiting:
                echoes[source.name] = Echo(source.name, SKIPPED, headline=f"needs a {source.accepts[0].upper()}")
        ordered = [echoes[s.name] for s in side if s.name in echoes]
        if target.facts:
            ordered.insert(0, local_echo(target))
        hashes = {k: v for k, v in known.items() if k not in HOST_KINDS}
        finding = conclude(target, hashes, ordered, {s.name: s for s in side}, self.book, self.cves)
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


def trails(finding: Finding, limit: int = 5) -> list[Target]:
    """Indicators worth checking next: a sample's C2, a domain's addresses, an address's samples."""
    wanted = {
        "file": ("c2", "delivery"), "url": ("sample", "resolves"), "domain": ("resolves", "sample", "delivery"),
        "ip": ("sample", "delivery"),
    }[finding.kind]  # fmt: skip
    words = {"c2": "C2 of", "delivery": "delivers", "resolves": "address of", "sample": "sample tied to"}
    out: dict[str, Target] = {}
    for link in wanted:
        for item in finding.network:
            if item["kind"] != link:
                continue
            value = item["value"]
            if not classify(value) and ":" in value:  # C2s are often written as address:port
                value = value.rsplit(":", 1)[0].strip("[]")
            target = Target(value, f"{words[link]} {finding.query[:48]}")
            if target.kind != "unknown" and not target.hollow:
                out.setdefault(value, target)
    return list(out.values())[:limit]
