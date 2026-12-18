"""API keys: formats, masking, storage, the setup walkthrough, rejections, pacing and what exports leave out."""

import csv
import io
import json
import logging
import threading
import tomllib
from pathlib import Path

import pytest
from rich.console import Console

from hashbat import cli, config, export, keys, net, render, setup
from hashbat.cache import Cache
from hashbat.config import Config, ConfigError, load, store_key
from hashbat.engine import Engine
from hashbat.exploits import CveBook
from hashbat.models import ERROR, HIT, LOCAL, MALICIOUS, MISS, SKIPPED, Echo
from hashbat.net import Client, KeyRejected, NotFound, Pacer, QuotaReached, SourceError
from hashbat.sources import FILE_SOURCES, HOST_SOURCES, build
from hashbat.sources.antivirus import VirusTotal
from hashbat.sources.base import Source
from hashbat.sources.community import Otx
from hashbat.sources.hosts import GreyNoise
from hashbat.targets import Target
from hashbat.verdict import conclude

MD5 = "84c82835a5d21bbcf75a61706d8ab549"
OTHER = "a1" * 16
VT_KEY = "deadbeef" * 7 + "cafea1b2"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9P"


# --- formats and masking


def test_every_key_format_accepts_its_sample(some_keys):
    assert all(keys.check(name, key) == "" for name, key in some_keys.items())
    assert keys.check("maltiverse", JWT) == "" and keys.check("opentip", "aB3+/" * 8 + "==") == ""


@pytest.mark.parametrize(
    "name,key",
    [
        ("virustotal", VT_KEY[:-1]),
        ("virustotal", VT_KEY + "0"),
        ("virustotal", "g" + VT_KEY[1:]),
        ("virustotal", VT_KEY + "\n"),
        ("otx", "x" * 64),
        ("urlscan", "0123456789abcdef0123456789abcdef"),
        ("abuseipdb", "ab" * 32),
        ("abusech", "short"),
        ("abusech", "two words that are long enough"),
        ("malshare", "YOUR-API-KEY-GOES-HERE"),
    ],
)
def test_bad_formats_are_explained_without_the_key(name, key):
    problem = keys.check(name, key)
    assert f"got {len(key)} characters" in problem and key not in problem


def test_masking():
    assert keys.mask(VT_KEY) == "****a1b2"
    assert keys.mask("elevenchars") == "****" and keys.mask("") == "****"  # four of eleven would give away too much
    keys.guard(VT_KEY, "ab")
    assert keys.redact(f"GET /users/{VT_KEY} about") == "GET /users/****a1b2 about"


def test_logs_are_masked_even_in_tracebacks():
    keys.guard(VT_KEY)
    try:
        raise ValueError(f"bad {VT_KEY}")
    except ValueError as exc:
        record = logging.LogRecord("hashbat", 10, "", 0, "key %s", (VT_KEY,), (type(exc), exc, exc.__traceback__))
    text = cli._Masked().format(record)
    assert "Traceback" in text and "****a1b2" in text and VT_KEY not in text


def test_errors_are_masked(monkeypatch, capsys):
    def fail(*_):
        raise SourceError(f"odd reply about {VT_KEY}")

    keys.guard(VT_KEY)
    monkeypatch.setitem(cli.HANDLERS, "sources", fail)
    assert cli.main(["sources"]) == 2
    assert VT_KEY not in (err := capsys.readouterr().err) and "****a1b2" in err


def test_keys_from_the_environment_are_guarded_too(monkeypatch):
    monkeypatch.setenv("HASHBAT_VIRUSTOTAL_KEY", VT_KEY)
    engine = Engine(Config(misp=[{"url": "https://m.test", "key": "misp-secret"}]), Cache(None))
    assert {VT_KEY, "misp-secret"} <= set(engine.client.secrets)


# --- the config file


def test_the_example_file_is_the_template_and_lists_every_source():
    text = (Path(__file__).parent.parent / "config.example.toml").read_text(encoding="utf-8")
    assert text == config.TEMPLATE, "run: python -c 'from hashbat.config import TEMPLATE; print(TEMPLATE, end=\"\")'"
    assert set(tomllib.loads(text)["keys"]) == set(keys.SERVICES)
    for cls in (*FILE_SOURCES, *HOST_SOURCES):
        assert (cls.key_name in keys.SERVICES) if cls.key_name else (cls.name in keys.KEYLESS), cls.name
    for service in keys.SERVICES.values():
        assert f"Sign up: {service.signup}" in text and f"Free: {service.free}. Limit: {service.limit}." in text


def test_storing_a_key_changes_one_line_and_tightens_permissions(tmp_path):
    path = tmp_path / "c.toml"
    path.write_text("# mine\n[keys]\nvirustotal = \"\"   # note\r\nOTX = 'old'\n[pace]\notx = 3\n", newline="")
    path.chmod(0o644)
    store_key(path, "virustotal", VT_KEY)
    store_key(path, "otx", "new")
    store_key(path, "malshare", "added")
    assert path.read_bytes().decode() == (
        f'# mine\n[keys]\nmalshare = "added"\nvirustotal = "{VT_KEY}"   # note\r\nOTX = "new"\n[pace]\notx = 3\n'
    )
    assert path.stat().st_mode & 0o777 == 0o600 and list(tmp_path.iterdir()) == [path]
    assert load(path).key("virustotal") == VT_KEY


def test_storing_a_key_creates_a_private_file_and_follows_links(tmp_path):
    path = tmp_path / "new" / "config.toml"
    store_key(path, "otx", "x")
    assert path.stat().st_mode & 0o777 == 0o600 and load(path).keys == {"otx": "x"}
    link = tmp_path / "link.toml"
    link.symlink_to(path)
    store_key(link, "otx", "y")
    assert link.is_symlink() and load(path).keys == {"otx": "y"}


def test_a_layout_that_cannot_be_edited_safely_is_left_alone(tmp_path):
    path = tmp_path / "c.toml"
    path.write_text('keys.otx = "a"\n')
    with pytest.raises(ConfigError, match="by hand"):
        store_key(path, "otx", "SECRET-VALUE")
    assert path.read_text() == 'keys.otx = "a"\n'


def test_config_option_works_before_and_after_the_command(tmp_path, capsys):
    store_key(tmp_path / "x.toml", "virustotal", VT_KEY)
    for argv in (["-c", "x.toml", "keys"], ["keys", "-c", "x.toml"], ["--config=x.toml", "keys"]):
        assert cli.main(argv) == 0 and "****a1b2" in capsys.readouterr().out
    assert cli._arranged(["-c", "x.toml", MD5]) == ["check", "-c", "x.toml", MD5]
    assert cli._arranged([]) == ["check"] and cli._arranged(["--help"]) == ["--help"]
    assert cli.main(["-c", "missing.toml", "keys"]) == 2


# --- init and keys


@pytest.fixture
def typed(monkeypatch):
    """A terminal where each hidden prompt gets the next of these answers, and a record of keys tried."""
    tried = []

    def install(*answers, outcome=("good", "")):
        line = iter(answers)

        def secret(prompt=""):
            answer = next(line)
            if isinstance(answer, BaseException):
                raise answer
            return answer

        monkeypatch.setattr("sys.stdin", type("Tty", (io.StringIO,), {"isatty": lambda self: True})())
        monkeypatch.setattr("getpass.getpass", secret)
        monkeypatch.setattr("builtins.input", lambda *_: pytest.fail("a key must be read without echo"))
        outcomes = iter(outcome) if isinstance(outcome, list) else None
        monkeypatch.setattr(
            setup, "try_key", lambda n, k, s: tried.append((n, k)) or (next(outcomes) if outcomes else outcome)
        )
        return tried

    return install


def home():
    return config.config_dir() / "config.toml"


def test_init_with_every_prompt_skipped(typed, capsys):
    tried = typed(*[""] * 6)
    assert cli.main(["init"]) == 0 and not tried
    out = capsys.readouterr().out
    assert out.count("Skipped.") == 6 and "No keys added. 8 sources are ready" in out
    order = [out.index(keys.SERVICES[name].signup) for name in keys.MAIN]
    assert order == sorted(order) and keys.MAIN == (
        "virustotal", "abusech", "otx", "maltiverse", "malshare", "hybridanalysis"
    )  # fmt: skip
    assert home().read_text() == config.TEMPLATE and home().stat().st_mode & 0o777 == 0o600


def test_init_asks_again_after_a_bad_key(typed, capsys):
    # Refused by its format, refused by the service, then one that cannot be tested. The rest is skipped.
    good = VT_KEY[::-1]
    tried = typed("too-short", VT_KEY, good, *[""] * 5, outcome=[("rejected", ""), ("unsure", "timed out")])
    assert cli.main(["init"]) == 0 and tried == [("virustotal", VT_KEY), ("virustotal", good)]
    assert load().keys == {"virustotal": good}
    out = capsys.readouterr().out
    assert "does not look like a key for VirusTotal: expected 64" in " ".join(out.split())
    assert "VirusTotal rejected that key" in out and "could not be tested: timed out" in out
    assert "too-short" not in out and VT_KEY not in out and good not in out


def test_init_never_prints_a_key(typed, capsys, some_keys):
    typed(VT_KEY, some_keys["abusech"], "", "", "", "")
    assert cli.main(["init"]) == 0
    shown = capsys.readouterr()
    assert "Saved as ****a1b2" in shown.out and "2 keys added. 13 sources are ready" in shown.out
    assert VT_KEY not in shown.out + shown.err and some_keys["abusech"] not in shown.out + shown.err
    assert load().keys == {"virustotal": VT_KEY, "abusech": some_keys["abusech"]}
    typed(*[""] * 6)  # a second run keeps what is there
    assert cli.main(["init"]) == 0 and "Already set (****a1b2)" in capsys.readouterr().out
    assert load().key("virustotal") == VT_KEY


def test_init_keeps_what_was_saved_when_interrupted(typed, capsys):
    typed(VT_KEY, KeyboardInterrupt())
    assert cli.main(["init"]) == 0 and "1 key added" in capsys.readouterr().out
    assert load().keys == {"virustotal": VT_KEY}


def test_init_does_not_ask_for_keys_the_environment_sets(typed, monkeypatch, capsys):
    monkeypatch.setenv("HASHBAT_VIRUSTOTAL_KEY", VT_KEY)
    typed(*[""] * 5)
    assert cli.main(["init"]) == 0
    assert "Already set by HASHBAT_VIRUSTOTAL_KEY (****a1b2)" in capsys.readouterr().out


def test_keys_list_set_and_remove(typed, capsys, monkeypatch):
    assert cli.main(["keys"]) == 0
    assert "0 of 18 set. No config file yet" in capsys.readouterr().out and not home().exists()
    tried = typed(VT_KEY)
    assert cli.main(["keys", "set", "VirusTotal"]) == 0 and tried == [("virustotal", VT_KEY)]
    monkeypatch.setenv("HASHBAT_OTX_KEY", "nonsense")
    assert cli.main(["keys"]) == 0
    out = capsys.readouterr().out
    assert "****a1b2" in out and "wrong format" in out and "environment" in out
    assert VT_KEY not in out and "nonsense" not in out
    assert cli.main(["keys", "remove", "virustotal"]) == 0 and not load().keys
    assert cli.main(["keys", "remove", "virustotal"]) == 1


def test_keys_set_takes_a_piped_key(typed, monkeypatch):
    typed()
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{VT_KEY}\n"))
    assert cli.main(["keys", "set", "virustotal"]) == 0 and load().key("virustotal") == VT_KEY
    monkeypatch.setattr("sys.stdin", io.StringIO("wrong\n"))
    assert cli.main(["keys", "set", "virustotal"]) == 1 and load().key("virustotal") == VT_KEY


def test_source_names_lead_to_the_key_they_share():
    assert setup.resolve("MalwareBazaar") == setup.resolve("abuse.ch") == setup.resolve("yaraify") == "abusech"
    assert setup.resolve("hybrid-analysis") == "hybridanalysis"
    with pytest.raises(ValueError, match="needs no key"):
        setup.resolve("filescan")


@pytest.mark.parametrize("words", [["set", "virustotal", VT_KEY], ["set", VT_KEY], [VT_KEY], ["set"]])
def test_a_key_typed_as_an_argument_is_not_repeated(words, capsys):
    assert cli.main(["keys", *words]) == 2
    shown = capsys.readouterr()
    assert VT_KEY not in shown.out + shown.err


@pytest.mark.parametrize(
    "error,outcome",
    [(None, "good"), (NotFound(), "good"), (QuotaReached(), "good"), (KeyRejected("no"), "rejected"),
     (SourceError("timed out"), "unsure"), (KeyError("x"), "unsure")],
)  # fmt: skip
def test_the_test_call(monkeypatch, error, outcome):
    used = []

    def probe(self):
        used.append(self.key)
        if error:
            raise error

    monkeypatch.setattr(Source, "probe", probe)
    assert setup.try_key("virustotal", VT_KEY, Config(keys={"virustotal": "old"}))[0] == outcome
    assert used == [VT_KEY]


def test_probes_that_lookups_cannot_replace(answer):
    with pytest.raises(KeyRejected):
        answer(Otx, {"users/me": net.Resting("access denied")}).probe()
    with pytest.raises(SourceError) as caught:
        answer(GreyNoise, {}).probe()
    assert not isinstance(caught.value, KeyRejected)


# --- running with few or bad keys


def test_first_run_says_so_once_and_does_not_block(monkeypatch, capsys):
    monkeypatch.setattr(Engine, "check", lambda self, target, progress=None: conclude(target, {}, [], {}, self.book))
    line = "Keyless mode: 8 sources. Run 'hashbat init' to add free keys for VirusTotal and more."
    monkeypatch.setattr("builtins.input", lambda *_: pytest.fail("it must not ask"))
    assert cli.main([MD5, "--json"]) == 0
    shown = capsys.readouterr()
    assert shown.err.count(line) == 1 and len(shown.out.splitlines()) == 1
    config.write_template(home())
    assert cli.main([MD5, "--json"]) == 0 and "Keyless" not in capsys.readouterr().err


def make(name, behaviour, **attributes):
    """A source with canned answers. A list of behaviours is used up one by one."""

    class Fake(Source):
        def lookup(self, kind, value):
            self.asked.append(value)
            result = behaviour.pop(0) if isinstance(behaviour, list) else behaviour
            if isinstance(result, Exception):
                raise result
            return result

    Fake.name, Fake.title, Fake.about = name, name.title(), name
    for key, value in attributes.items():
        setattr(Fake, key, value)
    source = Fake(Config(keys={"virustotal": VT_KEY}), Client())
    source.asked = []
    return source


def engine(book, *sources, settings=None, **options):
    built = Engine(
        settings or Config(), Cache(None), sources=list(sources), book=book, cves=CveBook(None, {}), **options
    )
    built.said = []
    built.notify = built.said.append
    return built


def test_sources_without_a_key_are_shown_but_are_no_failure(book):
    idle = [make(name, NotFound(), key_name=name) for name in ("triage", "mwdb")]
    finding = engine(book, make("plain", NotFound()), *idle).check(Target(MD5))
    assert [(e.state, e.headline) for e in finding.echoes[1:]] == [(SKIPPED, "needs key")] * 2
    assert not any("again" in lead for lead in finding.leads) and "failed" not in finding.summary
    assert not idle[0].asked
    console = Console(file=io.StringIO(), width=80)
    render.card(console, finding, 1, 1)
    text = console.file.getvalue()
    assert "KNOWN_BY: 0/1" in text and "[x]" not in text and "failed" not in text
    console = Console(file=io.StringIO(), width=80)
    render.card(console, finding, 1, 1, verbose=True)
    text = console.file.getvalue()
    assert "triage, mwdb (needs key)" in text and "failed" not in text


def test_unasked_sources_are_grouped_by_reason():
    echoes = [Echo(f"source{n}", SKIPPED, headline="needs key") for n in range(20)]
    echoes.append(Echo("vt", SKIPPED, headline="key rejected"))
    text = render._echoes(echoes).plain
    assert text.count("(needs key)") == 1 and text.count("source") == 20 and "vt (key rejected)" in text


def test_a_badly_formatted_key_turns_off_only_its_source(book, monkeypatch):
    monkeypatch.setenv("HASHBAT_TRIAGE_KEY", "YOUR_KEY")
    settings = Config(keys={"virustotal": VT_KEY[:-1], "otx": VT_KEY})
    run = Engine(settings, Cache(None), book=book)
    problems = " ".join(run.key_problems())
    assert "VirusTotal is off for this run: key 'virustotal'" in problems and "got 63 characters" in problems
    assert "HASHBAT_TRIAGE_KEY has the wrong format" in problems and "keys set triage" in problems
    assert VT_KEY[:-1] not in problems and "YOUR_KEY" not in problems
    ready = run.side(False)
    assert not ready["virustotal"] and not ready["triage"] and ready["otx"] and ready["filescan"]


def test_a_rejected_key_turns_off_every_source_that_shares_it(book):
    first, second = (make(n, KeyRejected("no"), key_name="virustotal") for n in ("one", "two"))
    run = engine(book, first, second, make("plain", Echo("plain", HIT, MALICIOUS, 1)))
    findings = list(run.sweep([Target(MD5), Target(OTHER)], width=1))
    assert [len(first.asked), len(second.asked)] <= [1, 1] and len(run.said) == 1
    assert "VirusTotal rejected the key and is off for this run" in run.said[0] and VT_KEY not in run.said[0]
    for finding in findings:
        assert [(e.state, e.headline) for e in finding.echoes[:2]] == [(SKIPPED, "key rejected")] * 2
        assert finding.echoes[2].state == HIT


class Reply:
    def __init__(self, code, text="", headers=None):
        self.status_code, self.text, self.headers = code, text, headers or {}


@pytest.mark.parametrize(
    "code,text",
    [
        (401, ""),
        (403, '{\n "query_status": "unknown_auth_key"\n}'),
        (403, '{"message":"Invalid API key. Please verify your credentials and try again."}'),
        (400, "User specified in `api_key` GET variable does not exist"),
    ],
)
def test_rejections_are_recognised_whatever_the_status(code, text):
    with pytest.raises(KeyRejected):
        Client._check(Reply(code, text), (404,))


def test_other_refusals_are_not_mistaken_for_a_bad_key():
    for reply in (Reply(403, "quota exceeded"), Reply(400, "bad hash")):
        with pytest.raises(SourceError) as caught:
            Client._check(reply, (404,))
        assert not isinstance(caught.value, KeyRejected)
    with pytest.raises(QuotaReached) as caught:
        Client._check(Reply(429, headers={"Retry-After": "30"}), (404,))
    assert caught.value.retry_after == 30


# --- pacing


class Clock(threading.Event):
    """Time that only moves when someone waits for it."""

    def __init__(self):
        super().__init__()
        self.now, self.naps = 1000.0, []

    def wait(self, timeout=None):
        self.naps.append(round(timeout))
        self.now += timeout
        return self.is_set()


@pytest.fixture
def clock(monkeypatch):
    fake = Clock()
    monkeypatch.setattr(net.time, "monotonic", lambda: fake.now)
    return fake


def vt(**settings):
    return VirusTotal(Config(keys={"virustotal": VT_KEY}, **settings), Client())


def test_virustotal_is_spaced_for_the_free_api(clock):
    pacer = vt().pacer
    for _ in range(5):
        pacer.wait(clock)
    assert clock.naps == [0, 15, 15, 15, 15]
    clock.now += 100  # after a pause nothing is owed
    pacer.wait(clock)
    assert clock.naps[-1] == 0


def test_requests_per_minute_is_configurable(tmp_path):
    path = tmp_path / "c.toml"

    def interval(text):
        path.write_text(text)
        return vt(pace=load(path).pace).pacer.interval

    assert interval("[virustotal]\nvt_requests_per_minute = 600\n") == 0.1
    assert interval("[virustotal]\nvt_requests_per_minute = 60\n[pace]\nvirustotal = 15\n") == 1
    assert interval("[pace]\nvirustotal = 5\n") == 5 and interval(config.TEMPLATE) == 15
    for wrong in ("0", "-1", "true", "nan", '"fast"'):
        with pytest.raises(ConfigError):
            interval(f"[virustotal]\nvt_requests_per_minute = {wrong}\n")


def test_files_and_hosts_share_one_allowance():
    files, hosts = build(Config(), Client())
    pacers = {s.name: s.pacer for s in files}
    assert all(s.pacer is pacers[s.name] for s in hosts if s.name in pacers)


def test_a_hold_keeps_everyone_back_and_grows(clock):
    pacer = Pacer(0)
    assert pacer.hold() == 60 and pacer.hold() == 0  # the second thread to notice adds nothing
    pacer.wait(clock)
    assert clock.naps == [60]
    assert [pacer.hold(), clock.wait(120), pacer.hold(), clock.wait(240)][::2] == [120, 240]
    assert pacer.hold(5) == 5
    clock.wait(5)
    pacer.relax()
    assert pacer.hold() == 60


def test_a_call_already_queued_waits_again_when_the_quota_runs_out(clock):
    pacer = Pacer(15)
    pacer.wait(clock)
    sleep = clock.wait

    def interrupted(timeout=None):
        clock.wait = sleep
        pacer.hold()
        return sleep(timeout)

    clock.wait = interrupted
    pacer.wait(clock)
    assert clock.now == 1060


def virustotal_replies(monkeypatch, clock, *replies):
    queue = list(replies)

    def fake(self, method, url, *, pacer=None, **_):
        if pacer:
            pacer.wait(clock)
        reply = queue.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return {"data": {"attributes": {"last_analysis_stats": {"malicious": 50, "undetected": 20}}}}

    monkeypatch.setattr(Client, "json", fake)
    return queue


def test_vt_wait_quota_retries_until_it_gets_an_answer(book, monkeypatch, clock):
    run = engine(book, vt(), vt_wait_quota=True)
    left = virustotal_replies(monkeypatch, clock, QuotaReached(), QuotaReached(), "ok")
    echo = run.check(Target(MD5)).echoes[0]
    assert echo.state == HIT and not left and sum(clock.naps) == 180
    assert run.said == [
        f"VirusTotal: rate limit or quota reached. Waiting {n} s, then trying again." for n in (60, 120)
    ]


def test_without_the_option_a_quota_error_ends_virustotal_for_the_run(book, monkeypatch, clock):
    run = engine(book, vt())
    virustotal_replies(monkeypatch, clock, QuotaReached())
    states = [f.echoes[0].state for f in run.sweep([Target(MD5), Target(OTHER)], width=1)]
    assert states == [ERROR, ERROR] and not run.said


def test_vt_wait_quota_is_only_for_virustotal(book):
    other = make("other", [QuotaReached(), NotFound()])
    assert engine(book, other, vt_wait_quota=True).check(Target(MD5)).echoes[0].state == ERROR
    patient = make("other", [QuotaReached(retry_after=0.01), NotFound()])
    assert engine(book, patient, wait_quota=True).check(Target(MD5)).echoes[0].state == MISS


def test_the_progress_line_counts_down(book, clock):
    source = vt()
    run = engine(book, source)
    assert run.waiting() == ""
    source.pacer._waiting.append(clock.now + 12)
    assert run.waiting() == "VirusTotal rate limit, next request in 12 s"
    source.pacer.hold(45)
    assert run.waiting() == "VirusTotal quota used up, trying again in 45 s"
    status = cli.Progress(Console(file=io.StringIO()), "listening…", run.waiting)
    assert status._line().text.plain == "listening…  ·  VirusTotal quota used up, trying again in 45 s"
    clock.now += 40
    assert status._line().text.plain.endswith("in 5 s")


# --- exports


@pytest.fixture
def findings(book):
    idle = Echo("virustotal", SKIPPED, headline="needs key")
    first = [Echo(LOCAL, HIT), idle, Echo("otx", HIT, MALICIOUS, 1, "3 pulses"), Echo("cymru", MISS)]
    second = [idle, Echo("otx", ERROR, headline="timed out"), Echo("filescan", SKIPPED, headline="needs a SHA256")]
    return [conclude(Target(v), {"md5": v}, e, {}, book) for v, e in ((MD5, first), (OTHER, second))]


def test_exports_leave_out_sources_that_were_not_queried(findings, tmp_path):
    for suffix in (".csv", ".json", ".jsonl", ".html"):
        assert export.write(findings, tmp_path / f"r{suffix}") == []
        assert "needs key" not in (tmp_path / f"r{suffix}").read_text()
    rows = list(csv.DictReader((tmp_path / "r.csv").open()))
    assert list(rows[0])[len(export.tables.COLUMNS) :] == ["otx", "cymru"]
    assert [(r["otx"], r["cymru"]) for r in rows] == [("3 pulses", "not seen"), ("no answer: timed out", "")]
    data = json.loads((tmp_path / "r.json").read_text())["findings"]
    assert [[e["source"] for e in f["echoes"]] for f in data] == [[LOCAL, "otx", "cymru"], ["otx"]]
    page = (tmp_path / "r.html").read_text()
    assert page.count('<th class="src">') == 2 and "<span>otx</span>" in page and "filescan" not in page


def test_appending_keeps_the_columns_the_file_has(findings, tmp_path):
    path = tmp_path / "r.csv"
    export.write(findings[1:], path)
    assert export.already_in(path) == {OTHER}
    assert export.write(findings[:1], path, append=True) == ["cymru"]
    rows = list(csv.DictReader(path.open()))
    assert [r["otx"] for r in rows] == ["no answer: timed out", "3 pulses"] and None not in rows[1]
