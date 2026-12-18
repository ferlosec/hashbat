"""Command line entry point."""

from __future__ import annotations

import argparse
import dataclasses
import json
import logging
import sys
import threading
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.live import Live
from rich.logging import RichHandler
from rich.spinner import Spinner
from rich.table import Table
from rich.text import Text

from . import __version__, art, config, export, fetch, localfile, menu, palette, render, setup, virustotal, watch
from . import hunt as hunting
from .cache import Cache
from .correlate import clusters
from .engine import Engine, trails
from .keys import redact
from .models import ERROR, RATINGS, Echo, Finding
from .net import NotFound, SourceError
from .sources.base import TEST_FILE, TEST_HOST
from .targets import Target, complaint, extract, host_of
from .verdict import conclude

NO_HASHES = "no SHA-256, SHA-1 or MD5 hashes found in the input"
NO_HOSTS = "no IP addresses, domains or URLs found in the input"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hashbat",
        description="Check file hashes against many threat-intelligence sources at once.",
        epilog="'check' is the default command, so 'hashbat <hash>' works. With no input it prompts for a hash.",
    )
    parser.add_argument("--version", action="version", version=f"hashbat {__version__}")
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")

    settings = argparse.ArgumentParser(add_help=False)
    settings.add_argument(
        "-c", "--config", metavar="PATH",
        help="config file (default: ./hashbat.toml, then ~/.config/hashbat/config.toml)",
    )  # fmt: skip

    common = argparse.ArgumentParser(add_help=False, parents=[settings])
    group = common.add_argument_group("sources and cache")
    group.add_argument("--only", metavar="A,B", default="", help="query only these sources")
    group.add_argument("--skip", metavar="A,B", default="", help="leave these sources out")
    group.add_argument(
        "--deep", action="store_true", help="also fetch VirusTotal behaviour, related hosts and comments"
    )
    group.add_argument("--wait-quota", action="store_true", help="when a source runs out of quota, wait for more")
    group.add_argument(
        "--vt-wait-quota", action="store_true", help="the same for VirusTotal only: wait and retry instead of failing"
    )
    group.add_argument("--cache", metavar="FILE", help="use this cache file, for example one per investigation")
    group.add_argument("--no-cache", action="store_true", help="do not read or write the cache")
    group.add_argument("--refresh", action="store_true", help="ignore cached answers and store new ones")
    group.add_argument("--debug", action="store_true", help="log every request (keys are never logged)")

    screen = argparse.ArgumentParser(add_help=False)
    screen.add_argument(
        "--no-banner", action="store_true", help="leave out the banner and status lines, as HASHBAT_NO_BANNER=1 does"
    )

    results = argparse.ArgumentParser(add_help=False)
    group = results.add_argument_group("results")
    group.add_argument(
        "-o",
        "--output",
        action="append",
        default=[],
        metavar="FILE",
        help=f"write results, by suffix: {' '.join(export.FORMATS)} (repeatable)",
    )
    group.add_argument(
        "--append", action="store_true", help="add to existing .csv or .jsonl files and skip what they already hold"
    )
    group.add_argument("--json", action="store_true", help="print JSON Lines instead of text")
    group.add_argument("-v", "--verbose", action="store_true", help="show everything: campaign context, scoring, links")
    group.add_argument("-q", "--quiet", action="store_true", help="one line per indicator, for triage in bulk")
    group.add_argument(
        "--sort",
        choices=("score", "family", "comment", "seen"),
        help="order the results, which are then shown all at the end",
    )
    group.add_argument("--limit", type=int, default=0, metavar="N", help="stop after N lookups")
    group.add_argument("-j", "--jobs", type=int, default=4, metavar="N", help="lookups in flight at once (default 4)")
    group.add_argument("--fail-on", choices=("suspicious", "malicious"), help="exit 3 if anything rates this or worse")
    group = results.add_argument_group("going further")
    group.add_argument(
        "--follow",
        nargs="?",
        type=int,
        const=5,
        default=0,
        metavar="N",
        help="then check up to N C2 hosts, addresses and samples tied to each bad result (default 5)",
    )
    group.add_argument(
        "--vt-comment",
        metavar="TEXT",
        help="post a PUBLIC VirusTotal comment on each file; fills in {comment}, {family} and {rating}",
    )
    group.add_argument("--vt-rescan", action="store_true", help="ask VirusTotal to scan each known file again")

    inputs = argparse.ArgumentParser(add_help=False)
    group = inputs.add_argument_group("input")
    group.add_argument(
        "-f", "--file", action="append", default=[], metavar="FILE",
        help="text, CSV or log file to search, whatever its layout (repeatable)",
    )  # fmt: skip
    group.add_argument("--dups", action="store_true", help="keep repeated entries")

    samples = argparse.ArgumentParser(add_help=False)
    samples.add_argument(
        "indicators", nargs="*", metavar="HASH", help="SHA-256, SHA-1 or MD5, or text containing them; - reads stdin"
    )
    samples.add_argument(
        "-s", "--samples", action="append", default=[], metavar="PATH",
        help="hash, inspect and check local files, also inside ZIPs; nothing is uploaded (repeatable)",
    )  # fmt: skip

    check = commands.add_parser(
        "check", parents=[screen, samples, inputs, results, common], help="check hashes (the default)"
    )
    check.set_defaults(hosts=False, only_resolving=False, ping=False, fetch=None)

    hosts = commands.add_parser(
        "hosts", parents=[screen, inputs, results, common], help="check IPs, domains and URLs instead"
    )
    hosts.add_argument(
        "indicators", nargs="*", metavar="HOST", help="IP, domain or URL, or text containing them; - reads stdin"
    )
    hosts.add_argument("--only-resolving", action="store_true", help="drop domains and URLs that no longer resolve")
    hosts.add_argument("--ping", action="store_true", help="ping each host. This contacts it from your network")
    hosts.add_argument(
        "--fetch",
        metavar="DIR",
        type=Path,
        help="download what each URL serves into DIR. This contacts the server from your network",
    )
    hosts.set_defaults(hosts=True, samples=[])

    hunt = commands.add_parser("hunt", parents=[results, common], help="find samples by family, rule, actor, imphash…")
    hunt.add_argument("query", nargs="?", default="", help=hunting.HELP)
    fields = hunt.add_argument_group("or name the field")
    for name in hunting.FIELDS:
        if name not in ("any", "vt"):
            fields.add_argument(f"--{name}", metavar="VALUE", help=f"the same as {name}:VALUE")
    hunt.add_argument("--max-age", type=int, default=0, metavar="DAYS", help="only matches seen in the last DAYS days")
    hunt.add_argument("--min-detections", type=int, default=0, metavar="N", help="only matches N engines detect")
    hunt.add_argument("--list", action="store_true", help="print the indicators without checking them")

    retro = commands.add_parser("retrohunt", parents=[results, common], help="triage a VirusTotal retrohunt")
    retro.add_argument("job", help="retrohunt id, such as user-1234567890")
    retro.add_argument("--enrich", action="store_true", help="check every match against all other sources as well")

    seek = commands.add_parser("fetch", parents=[common], help="download samples, still locked in their archives")
    seek.add_argument("indicators", nargs="+", metavar="HASH_OR_URL")
    seek.add_argument("-d", "--dir", type=Path, default=Path("samples"), help="folder to save to (default ./samples)")
    seek.add_argument(
        "--live", action="store_true", help="allow URLs. This contacts the attacker's server from your network"
    )

    again = commands.add_parser(
        "watch", parents=[samples, inputs, common], help="check again later and report what changed"
    )
    again.add_argument("--hosts", action="store_true", help="watch IPs, domains and URLs instead of hashes")
    again.add_argument("--every", type=watch.period, default="6h", metavar="TIME", help="30m, 6h, 1d (default 6h)")
    again.add_argument("--once", action="store_true", help="check once and exit, for cron")
    again.add_argument("--webhook", metavar="URL", help="Slack, Teams, Discord or Mattermost URL to report changes to")

    history = commands.add_parser("history", parents=[common], help="how a rating moved over time")
    history.add_argument("indicator", metavar="HASH", help="a hash, or a host you checked before")

    commands.add_parser("quota", parents=[common], help="show how much VirusTotal quota is left")

    sources = commands.add_parser("sources", parents=[common], help="list sources and their status")
    sources.add_argument("--test", action="store_true", help="send a live query to each source to prove its key works")

    serve = commands.add_parser("serve", parents=[screen, common], help="run the web interface and JSON API")
    serve.add_argument("--host", default="127.0.0.1", help="address to listen on (default 127.0.0.1)")
    serve.add_argument("-p", "--port", type=int, default=8338, help="port (default 8338)")

    init = commands.add_parser("init", parents=[settings], help="add free API keys step by step")
    init.add_argument("path", nargs="?", help="the same as --config PATH")

    keys = commands.add_parser(
        "keys", parents=[settings], help="list, set or remove API keys",
        usage="hashbat keys [-h] [-c PATH] [set SOURCE | remove SOURCE]",
        description="List the API keys in use, masked. 'set' asks for a key without showing it, 'remove' deletes one.",
    )  # fmt: skip
    keys.add_argument("words", nargs="*", metavar="set|remove SOURCE", help="for example: set virustotal")

    cache = commands.add_parser("cache", help="inspect or empty the cache")
    cache.add_argument("action", choices=("stats", "clear"))
    return parser


def _names(text: str) -> list[str]:
    return [part.strip() for part in text.split(",") if part.strip()]


def _cache_path(args: argparse.Namespace) -> Path | None:
    if args.no_cache:
        return None
    return Path(args.cache) if args.cache else config.cache_dir() / "echoes.db"


def _engine(args: argparse.Namespace) -> Engine:
    settings = config.load(args.config)
    if args.deep:
        settings = dataclasses.replace(settings, deep=True)
    cache = Cache(_cache_path(args), hit_days=settings.hit_days, miss_days=settings.miss_days)
    return Engine(
        settings,
        cache,
        only=_names(args.only),
        skip=_names(args.skip),
        refresh=args.refresh,
        wait_quota=args.wait_quota,
        vt_wait_quota=args.vt_wait_quota,
    )


def _announce(engine: Engine, err: Console, hosts: bool = False) -> None:
    """Say what is wrong with the keys, or that there are none, and pass on later news from the engine."""
    engine.notify = lambda text: err.print(Text(render.clean(text, 600), style=palette.WARN))
    for problem in engine.key_problems():
        err.print(Text(render.clean(problem, 600), style=palette.ERROR))
    if engine.config.fresh:
        count = sum(engine.side(hosts).values())
        line = f"Keyless mode: {count} sources. Run 'hashbat init' to add free keys for VirusTotal and more."
        err.print(Text(line, style="dim"), soft_wrap=True)


def _find(lines: Iterable[str], hosts: bool, *, sure: bool = False, repeats: bool = False) -> list[Target]:
    """Hashes in some text, or only its IPs, domains and URLs."""
    found = extract(lines, hosts=hosts, sure=sure, repeats=repeats)
    return [t for t in found if t.is_host == hosts]


def _collect(args: argparse.Namespace, note: Callable[[str], None]) -> list[Target]:
    found: list[Target] = []
    typed = [i for i in args.indicators if i != "-"]
    for item in typed:
        # One word is meant as an indicator. A sentence is text to search.
        here = _find([item], args.hosts, sure=" " not in item, repeats=args.dups)
        if not here:
            note(f"Skipped {item[:80]}: {complaint(item, hosts=args.hosts)}")
        found += here
    for name in args.file:
        with open(name, encoding="utf-8", errors="replace") as handle:
            found += _find(handle, args.hosts, repeats=args.dups)
    for name in args.samples:
        root = Path(name)
        if not root.exists():
            raise FileNotFoundError(2, "No such file or directory", name)
        found += localfile.scan(root)
    if "-" in args.indicators or not (typed or args.file or args.samples):
        found += _find(sys.stdin, args.hosts, repeats=args.dups)
    if not found:
        raise ValueError(NO_HOSTS if args.hosts else NO_HASHES)
    return found if args.dups else list({t.value: t for t in reversed(found)}.values())[::-1]


def _outputs(args: argparse.Namespace) -> tuple[list[Path], set[str]]:
    """Check the output files now, not after an hour of lookups."""
    paths = [Path(p) for p in args.output]
    done: set[str] = set()
    for number, path in enumerate(paths):
        if export.format_of(path) is None:
            raise ValueError(f"cannot tell the format of {path}. Use one of: {', '.join(export.FORMATS)}")
        if not path.parent.is_dir():
            raise ValueError(f"no such folder: {path.parent}")
        if args.append:
            held = export.already_in(path)
            done = held if number == 0 else done & held
    if args.append and not paths:
        raise ValueError("--append needs -o FILE")
    return paths, done


ORDER: dict[str, Callable[[Finding], object]] = {
    "score": lambda f: -f.score,
    "family": lambda f: (f.families[0].name.lower() if f.families else "~", -f.score),
    "comment": lambda f: f.comment.lower(),
    "seen": lambda f: f.first_seen or "~",
}


class Progress:
    """A spinner line that is gone before anything else is printed.

    It lives on stderr while results go to stdout, and rich cannot coordinate
    two consoles. So it has to be taken down for each result and put up again.
    """

    def __init__(self, console: Console, text: str, waiting: Callable[[], str] = str) -> None:
        self.console, self.text = console, text
        self.waiting = waiting  # asked on every redraw, so that a countdown moves
        self._spinner = Spinner("dots")
        self._live: Live | None = None

    def _line(self) -> Spinner:
        wait = self.waiting()
        self._spinner.text = Text(f"{self.text}{f'  ·  {wait}' if wait else ''}", no_wrap=True, overflow="crop")
        return self._spinner

    def __enter__(self) -> Progress:
        self._live = Live(get_renderable=self._line, console=self.console, transient=True, refresh_per_second=12)
        self._live.start()
        return self

    def __exit__(self, *_: object) -> None:
        if self._live:
            self._live.stop()
            self._live = None

    def update(self, text: str) -> None:
        self.text = text

    @contextmanager
    def cleared(self) -> Iterator[None]:
        self.__exit__()
        try:
            yield
        finally:
            self.__enter__()


class Batch:
    """One run over a list of indicators, with everything that happens around it."""

    def __init__(self, args: argparse.Namespace, out: Console, err: Console) -> None:
        self.args, self.out, self.err = args, out, err
        self.paths, self.done = _outputs(args)
        if args.jobs < 1 or args.limit < 0:
            raise ValueError("--jobs and --limit take positive numbers")
        self.engine = _engine(args)
        _announce(self.engine, err, getattr(args, "hosts", False))
        self.vt = virustotal.client(self.engine) if args.vt_comment or args.vt_rescan else None
        self.findings: list[Finding] = []
        self.interrupted = False

    @property
    def chatty(self) -> bool:
        """Whether to print the banner and status lines, which only a person at a terminal wants."""
        quiet = getattr(self.args, "quiet", False)
        return self.out.is_terminal and not self.args.json and not self.args.no_banner and not quiet

    def announce(self, text: str) -> None:
        if self.chatty:
            self.out.print(art.status(text), soft_wrap=True)

    def note(self, text: str, style: str = "dim") -> None:
        self.err.print(Text(render.clean(text, 600), style=style))

    def show(self, finding: Finding, total: int) -> None:
        self.findings.append(finding)
        if self.args.sort:
            return
        self._print(finding, len(self.findings), max(total, len(self.findings)))

    def _print(self, finding: Finding, number: int, total: int) -> None:
        if self.args.json:
            print(json.dumps(export.tables.record(finding), ensure_ascii=False), flush=True)
        elif getattr(self.args, "quiet", False):
            render.line(self.out, finding)
        else:
            render.card(self.out, finding, number, total, verbose=self.args.verbose)

    def sweep(self, targets: list[Target], extra: Callable[[Finding], None] | None = None) -> list[Finding]:
        """Check targets, showing each as it arrives. Returns the new findings."""
        self.announce(f"Processing {len(targets)} indicator{'s' * (len(targets) != 1)} ...")
        before = len(self.findings)
        total = before + len(targets)
        heard = 0
        lock = threading.Lock()
        with Progress(self.err, "listening…", self.engine.waiting) as status:

            def progress(_: Target, __: Echo) -> None:
                nonlocal heard
                with lock:
                    heard += 1
                    status.update(f"listening…  {len(self.findings)}/{total} checked, {heard} echoes")

            try:
                for finding in self.engine.sweep(targets, width=self.args.jobs, progress=progress):
                    if extra:
                        extra(finding)
                    with status.cleared():
                        self.show(finding, total)
                        self._virustotal(finding)
            except KeyboardInterrupt:
                self.interrupted = True
        return self.findings[before:]

    def follow(self, findings: list[Finding]) -> None:
        """Check what the bad ones lead to. One step only, or it would crawl the internet."""
        known = {f.query for f in self.findings} | self.done
        related: dict[str, Target] = {}
        for finding in findings:
            if finding.rating in ("malicious", "suspicious"):
                related.update({t.value: t for t in trails(finding, self.args.follow) if t.value not in known})
        if related and not self.interrupted:
            if not self.args.json:
                self.out.print(art.status(f"Following {len(related)} related indicators"), soft_wrap=True)
            self.sweep(list(related.values()))

    def _virustotal(self, finding: Finding) -> None:
        if not self.vt or finding.kind != "file" or not any(
            e.source == "virustotal" and e.state == "hit" for e in finding.echoes
        ):  # fmt: skip
            return
        try:
            if self.args.vt_rescan:
                virustotal.rescan(self.vt, finding.query)
                self.note(f"VirusTotal will scan {finding.query[:16]}… again")
            if self.args.vt_comment:
                text = self.args.vt_comment
                family = finding.families[0].name if finding.families else "unknown family"
                for name, value in (("comment", finding.comment), ("family", family), ("rating", finding.rating)):
                    text = text.replace(f"{{{name}}}", value)
                virustotal.comment(self.vt, finding.query, text)
                self.note(f"Commented on {finding.query[:16]}…")
        except (SourceError, NotFound) as exc:
            self.note(f"VirusTotal refused: {exc or 'file not found'}", palette.ERROR)

    def finish(self, expected: int) -> int:
        engine, findings = self.engine, self.findings
        engine.close()
        if self.args.sort:
            findings.sort(key=ORDER[self.args.sort])  # type: ignore[arg-type]
            for number, finding in enumerate(findings, 1):
                self._print(finding, number, len(findings))
        if not self.args.json and not getattr(self.args, "quiet", False):
            render.wrap_up(self.out, findings, clusters(findings), verbose=self.args.verbose)
        idle = [name for name, ready in engine.side(getattr(self.args, "hosts", False)).items() if not ready]
        if idle and self.args.verbose:
            self.announce(f"{len(idle)} more sources need a key: {', '.join(idle)}. Run 'hashbat init'.")
        if engine.book.problem:
            self.note(f"Family names were not normalised: {engine.book.problem}")
        for path in self.paths:
            homeless = export.write(findings, path, append=self.args.append)
            self.note(f"Wrote {path}")
            if homeless:
                self.note(f"It has no columns for {', '.join(homeless)}. Start a new file to get them.")
        if self.interrupted:
            self.note(f"Stopped after {len(findings)} of {expected} indicators.", palette.ERROR)
            return 130
        failing = {"malicious": RATINGS[:1], "suspicious": RATINGS[:2]}.get(self.args.fail_on, ())
        return 3 if any(f.rating in failing for f in findings) else 0

    def run(self, targets: list[Target], extra: Callable[[Finding], None] | None = None) -> int:
        fresh = [t for t in targets if t.value not in self.done]
        if len(fresh) < len(targets):
            self.note(f"Skipping {len(targets) - len(fresh)} that the output file already holds.")
        if self.args.limit:
            fresh = fresh[: self.args.limit]
        if fresh and not self.engine.active:
            raise ValueError("no source is ready. Run 'hashbat sources' to see what is missing")
        found = self.sweep(fresh, extra)
        if self.args.follow:
            self.follow(found)
        return self.finish(len(fresh))


def _resolving(engine: Engine, targets: list[Target], note: Callable[[str], None]) -> list[Target]:
    """Drop names that have no address any more."""
    dns = next((s for s in engine.host_sources if s.name == "dns"), None)
    if dns is None:
        raise ValueError("--only-resolving needs the dns source")

    def keep(target: Target) -> bool:
        host = host_of(target.value)
        if not target.is_host or Target(host).kind != "domain":
            return True
        echo = engine.ping(dns, "domain", host)
        return echo.state == ERROR or any(n["kind"] == "resolves" for n in echo.network)

    kept = [t for t in targets if keep(t)]
    if len(kept) < len(targets):
        note(f"Dropped {len(targets) - len(kept)} that no longer resolve.")
    return kept


def _as_command(name: str, args: argparse.Namespace) -> argparse.Namespace:
    """The defaults of another command, with the config and cache choices already made."""
    return argparse.Namespace(**(vars(_parser().parse_args([name])) | vars(args)))


def _check(args: argparse.Namespace, out: Console, err: Console) -> int:
    batch = Batch(args, out, err)
    if not (args.json or args.no_banner or args.quiet):
        art.show(out, __version__, batch.engine.readiness(args.hosts))

    def extra(finding: Finding) -> None:
        if finding.kind == "file" or "hollow" in finding.flags:
            return
        if args.ping:
            finding.facts["ping"] = fetch.ping(host_of(finding.query))
        if args.fetch and finding.kind == "url":
            try:
                path, target = fetch.payload(batch.engine, finding.query, args.fetch)
            except SourceError as exc:
                finding.facts["saved_as"] = f"nothing saved: {exc}"
                return
            finding.facts["saved_as"] = str(path)
            finding.network.insert(0, {"kind": "sample", "value": target.value})

    after = extra if args.ping or args.fetch else None
    if not (args.indicators or args.file or args.samples) and sys.stdin.isatty():
        # 'hashbat' alone gets the main menu. 'hashbat check' or 'hashbat hosts' asks for indicators at once.
        serve = lambda: _serve(_as_command("serve", args), out, err)  # noqa: E731
        return menu.Menu(batch, after, serve).run("" if getattr(args, "bare", False) else "1")
    targets = _collect(args, batch.note)
    if args.only_resolving:
        targets = _resolving(batch.engine, targets, batch.note)
    return batch.run(targets, after)


def _hunt_query(args: argparse.Namespace) -> str:
    """'imphash:abc' from --imphash abc, or the query as typed. Exactly one of them."""
    named = [f"{name}:{value}" for name in hunting.FIELDS if (value := getattr(args, name, None))]
    if len(named) + bool(args.query) != 1:
        raise ValueError("give one query: a word, field:value, or one option such as --imphash or --family")
    return named[0] if named else args.query


def _hunt(args: argparse.Namespace, out: Console, err: Console) -> int:
    args.query = _hunt_query(args)
    batch = Batch(args, out, err)
    with err.status(f"hunting for {args.query}…"):
        targets, notes = hunting.hunt(
            batch.engine, args.query, max_age=args.max_age, min_detections=args.min_detections, limit=args.limit or 100
        )
    for source, text in notes.items():
        batch.note(f"{source}: {text}")
    if not targets:
        batch.engine.close()
        err.print(Text("Nothing found.", style=palette.ERROR))
        return 1
    if args.list:
        batch.engine.close()
        for target in targets:
            print(f"{target.value}\t{render.clean(target.comment)}" if out.is_terminal else target.value)
        return 0
    return batch.run(targets)


def _retrohunt(args: argparse.Namespace, out: Console, err: Console) -> int:
    batch = Batch(args, out, err)
    vt = virustotal.client(batch.engine)
    matched: dict[str, tuple[set[str], Echo]] = {}
    with err.status("reading matches…") as status:
        try:
            for sha256, rule, echo in virustotal.retrohunt(vt, args.job):
                matched.setdefault(sha256, (set(), echo))[0].add(rule)
                status.update(f"reading matches…  {len(matched)} files")
                if args.limit and len(matched) >= args.limit:
                    break
            silent, finished = virustotal.silent_rules(
                vt, args.job, {r for rules, _ in matched.values() for r in rules}
            )
        except NotFound:
            raise SourceError("VirusTotal knows no retrohunt with that id") from None
    if args.enrich:
        for sha256, (_, echo) in matched.items():  # already paid for, so do not ask again
            batch.engine.cache.put(sha256, echo)
        code = batch.run([Target(sha, ", ".join(sorted(rules))) for sha, (rules, _) in matched.items()])
    else:
        lookup = {vt.name: vt}
        for sha256, (rules, echo) in matched.items():
            target = Target(sha256, ", ".join(sorted(rules)))
            if sha256 not in batch.done:
                hashes = {"sha256": sha256, **echo.hashes}
                batch.show(conclude(target, hashes, [echo], lookup, batch.engine.book, batch.engine.cves), len(matched))
        code = batch.finish(len(matched))
    counts: dict[str, int] = {}
    for rules, _ in matched.values():
        for rule in rules:
            counts[rule] = counts.get(rule, 0) + 1
    for rule, count in sorted(counts.items(), key=lambda kv: -kv[1]):
        batch.note(f"{count:>5}  {rule}")
    if silent and not args.limit:
        batch.note(f"Rules without a match: {', '.join(silent)}")
    if not finished:
        batch.note("The retrohunt is still running, so more matches may follow.", palette.WARN)
    return code


def _fetch(args: argparse.Namespace, out: Console, err: Console) -> int:
    engine = _engine(args)
    _announce(engine, err)
    failed = 0
    for target in extract(args.indicators, hosts=True, sure=True):
        if target.kind in ("ip", "domain"):
            continue  # the host part of a URL that is handled on its own
        try:
            if target.kind == "url":
                if not args.live:
                    raise SourceError("add --live to download from a URL. It contacts the server from your network")
                path, sample = fetch.payload(engine, target.value, args.dir)
                note = f"{sample.facts.get('file_type', 'unknown type')}, not encrypted, do not open it here"
            else:
                sha256 = target.value if target.kind == "sha256" else engine.check(target).hashes.get("sha256")
                if not sha256:
                    raise SourceError("no source knows its SHA-256, which downloads need")
                path, note = fetch.sample(engine, sha256, args.dir)
            out.print(Text(f"{path}  ").append(note, style="dim"), soft_wrap=True)
        except (SourceError, NotFound) as exc:
            failed += 1
            err.print(Text(f"{render.clean(target.value, 80)}: {exc or 'not found'}", style=palette.ERROR))
    engine.close()
    return int(failed > 0)


def _watch(args: argparse.Namespace, out: Console, err: Console) -> int:
    targets = _collect(args, lambda text: err.print(Text(render.clean(text, 600), style="dim")))
    engine = _engine(args)
    _announce(engine, err, args.hosts)
    webhook = args.webhook or engine.config.webhook
    if webhook and not webhook.startswith("https://"):
        raise ValueError("the webhook must be an https:// URL")

    try:
        problems = watch.run(
            engine, targets, lambda found: menu.report(out, found), every=args.every, once=args.once, webhook=webhook
        )
    finally:
        engine.close()
    for problem in problems:
        err.print(Text(problem, style=palette.ERROR))
    return int(bool(problems))


def _history(args: argparse.Namespace, out: Console, err: Console) -> int:
    target = next(iter(extract([args.indicator], hosts=True, sure=True)), None)
    if target is None:
        raise ValueError("that is not a hash, IP, domain or URL")
    cache = Cache(_cache_path(args))
    rows = cache.history(target.value)
    cache.close()
    if not rows:
        err.print(Text("Never checked, or checked with --no-cache.", style=palette.ERROR))
        return 1
    table = Table(box=None, padding=(0, 2), header_style="dim")
    for heading in ("when", "rating", "score", "family", "known by"):
        table.add_column(heading, overflow="fold")
    for seen, rating, score, family, known_by in rows:
        when = datetime.fromtimestamp(seen).astimezone().strftime("%Y-%m-%d %H:%M")
        table.add_row(
            when, Text(rating, style=render.BAND[rating]), str(score), Text(family), known_by.replace(",", ", ")
        )
    out.print(table)
    return 0


def _quota(args: argparse.Namespace, out: Console, err: Console) -> int:
    engine = _engine(args)
    _announce(engine, err)
    rows = virustotal.quota(virustotal.client(engine))
    engine.close()
    for name, used, allowed in rows:
        width = round(30 * min(1, used / allowed)) if allowed else 0
        bar = Text("█" * width, style=palette.PURPLE).append("░" * (30 - width), style="dim")
        out.print(Text(f"{name:<9}").append_text(bar).append(f"  {used:,} of {allowed:,} used"))
    return 0


def _sources(args: argparse.Namespace, out: Console, err: Console) -> int:
    engine = _engine(args)
    _announce(engine, err)
    results: list[dict[str, Echo] | None] = [None, None]
    if args.test:
        engine.refresh = True
        with err.status("asking every source about a WannaCry sample and a public DNS server…"):
            results = [{e.source: e for e in engine.check(Target(t)).echoes} for t in (TEST_FILE, TEST_HOST)]
    for title, side, result in zip(("Files", "Hosts"), (engine.sources, engine.host_sources), results, strict=True):
        if side:
            out.print(Text(f"\n  {title}", style="bold"))
            render.source_table(out, side, result)
    engine.close()
    rejected = any(s.trouble for s in (*engine.sources, *engine.host_sources))
    return int(rejected or any(e.state == ERROR for result in results if result for e in result.values()))


def _init(args: argparse.Namespace, out: Console, err: Console) -> int:
    return setup.init(config.locate(args.path or args.config), out)


def _keys(args: argparse.Namespace, out: Console, err: Console) -> int:
    path = config.locate(args.config)
    if not args.words:
        return setup.show(path, config.load(args.config), out)
    action, *rest = args.words
    if action not in ("set", "remove") or not rest:
        raise ValueError("use 'hashbat keys', 'hashbat keys set <source>' or 'hashbat keys remove <source>'")
    if len(rest) > 1:  # do not repeat it: it is probably a key
        raise ValueError("give only the source. Keys are asked for, so that they stay out of your shell history")
    name = setup.resolve(rest[0])
    return setup.put(name, path, out) if action == "set" else setup.drop(name, path, out)


def _cache(args: argparse.Namespace, out: Console, err: Console) -> int:
    cache = Cache(config.cache_dir() / "echoes.db")
    if args.action == "clear":
        out.print(f"Removed {cache.clear()} cached answers. The history of ratings is kept.")
    else:
        rows = cache.stats()
        for source, count in rows:
            out.print(f"{source:<16}{count:>7}", highlight=False)
        out.print(f"{'total':<16}{sum(c for _, c in rows):>7}", highlight=False)
    cache.close()
    return 0


def _serve(args: argparse.Namespace, out: Console, err: Console) -> int:
    from .server import run

    engine = _engine(args)
    _announce(engine, err)
    return run(engine, args.host, args.port, out, banner=not args.no_banner)


HANDLERS = {
    "check": _check, "hosts": _check, "hunt": _hunt, "retrohunt": _retrohunt, "fetch": _fetch, "watch": _watch,
    "history": _history, "quota": _quota, "sources": _sources, "serve": _serve, "init": _init, "keys": _keys,
    "cache": _cache,
}  # fmt: skip


class _Masked(logging.Formatter):
    """Takes keys out of everything that is logged, tracebacks included."""

    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


def _arranged(argv: list[str]) -> list[str]:
    """Add the default command, and let -c PATH come before the command as well as after it."""
    size = 2 if argv[:1] in (["-c"], ["--config"]) else int(bool(argv) and argv[0].startswith("--config="))
    lead, rest = argv[:size], argv[size:]
    if not rest or rest[0] not in (*HANDLERS, "-h", "--help", "--version"):
        rest.insert(0, "check")
    return rest if rest[0].startswith("-") else [rest[0], *lead, *rest[1:]]


def main(argv: Iterable[str] | None = None) -> int:
    given = list(sys.argv[1:] if argv is None else argv)
    argv = _arranged(given)
    args = _parser().parse_args(argv)
    args.bare = len(argv) > len(given)  # no command was typed, so 'check' was put in front
    out, err = Console(), Console(stderr=True)
    if getattr(args, "debug", False):
        handler = RichHandler(console=err, show_path=False, markup=False, highlighter=None)
        handler.setFormatter(_Masked())
        logging.getLogger("hashbat").addHandler(handler)
        logging.getLogger("hashbat").setLevel(logging.DEBUG)
    try:
        return HANDLERS[args.command](args, out, err)
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        sys.stderr.close()
        return 0
    except (config.ConfigError, SourceError, NotFound, ValueError, OSError) as exc:
        err.print(Text(redact(f"hashbat: {exc or 'not found'}"), style=palette.ERROR))
        return 2
