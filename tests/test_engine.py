import threading

import pytest

from hashbat.cache import Cache
from hashbat.config import Config, ConfigError, load, write_template
from hashbat.engine import Engine
from hashbat.models import HIT, MALICIOUS, Echo
from hashbat.net import Client, NotFound, Pacer, Resting, SourceError
from hashbat.sources.base import Source
from hashbat.targets import Target

MD5 = "84c82835a5d21bbcf75a61706d8ab549"
SHA256 = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"


def fake(name, behaviour, accepts=("sha256", "sha1", "md5")):
    class Fake(Source):
        def lookup(self, kind, value):
            self.asked.append((kind, value))
            result = behaviour(kind, value)
            if isinstance(result, Exception):
                raise result
            return result

    Fake.name, Fake.title, Fake.about, Fake.accepts = name, name, name, accepts
    source = Fake(Config(), Client())
    source.asked = []
    return source


def engine(*sources, book, cache=None, **kwargs):
    return Engine(Config(), cache or Cache(None), sources=list(sources), book=book, **kwargs)


def bad(name, **extra):
    return lambda *_: Echo(name, HIT, MALICIOUS, 0.9, **extra)


def test_a_resolved_hash_unlocks_pickier_sources(book):
    resolver = fake("resolver", bad("resolver", hashes={"md5": MD5, "sha256": SHA256}))
    picky = fake("picky", lambda *_: NotFound(), accepts=("sha256",))
    result = engine(resolver, picky, book=book).check(Target(MD5))
    assert picky.asked == [("sha256", SHA256)] and result.hashes["sha256"] == SHA256


def test_unresolvable_hash_is_reported_as_skipped(book):
    picky = fake("picky", bad("picky"), accepts=("sha256",))
    result = engine(fake("plain", lambda *_: NotFound()), picky, book=book).check(Target(MD5))
    assert not picky.asked and [e.state for e in result.echoes] == ["miss", "skipped"]


def test_an_answer_about_another_file_is_rejected(book):
    result = engine(fake("liar", bad("liar", hashes={"md5": "f" * 32, "sha256": SHA256})), book=book).check(Target(MD5))
    assert result.echoes[0].state == "error" and "sha256" not in result.hashes


def test_one_broken_source_does_not_spoil_the_rest(book):
    result = engine(fake("broken", lambda *_: KeyError("x")), fake("good", bad("good")), book=book).check(Target(MD5))
    assert [e.state for e in result.echoes] == ["error", "hit"] and result.rating == "suspicious"


def test_a_resting_source_is_not_asked_again(book):
    tired = fake("tired", lambda *_: Resting("quota"))
    list(engine(tired, book=book).sweep([Target(MD5), Target(SHA256)], width=1))
    assert len(tired.asked) == 1


def test_cache_keeps_answers_but_not_errors(book, tmp_path):
    cache = Cache(tmp_path / "c.db")
    steady, flaky = fake("steady", lambda *_: NotFound()), fake("flaky", lambda *_: SourceError("down"))
    for _ in range(2):
        engine(steady, flaky, book=book, cache=cache).check(Target(MD5))
    assert len(steady.asked) == 1 and len(flaky.asked) == 2
    engine(steady, flaky, book=book, cache=cache, refresh=True).check(Target(MD5))
    assert len(steady.asked) == 2 and cache.stats() == [("steady", 1)]


def test_cache_entries_expire(tmp_path):
    cache = Cache(tmp_path / "c.db", hit_days=0)
    cache.put(MD5, Echo("s", HIT, detections=(1, 2)))
    assert cache.get("s", MD5) is None


def test_hollow_hash_costs_no_lookups(book):
    source = fake("s", bad("s"))
    assert (
        "hollow" in engine(source, book=book).check(Target("d41d8cd98f00b204e9800998ecf8427e")).flags
        and not source.asked
    )


def test_sweep_keeps_order_and_unknown_names_are_refused(book):
    targets = [Target(f"{n:032x}") for n in range(10, 30)]
    assert [f.query for f in engine(fake("s", bad("s")), book=book).sweep(targets)] == [t.value for t in targets]
    with pytest.raises(ValueError, match="nope"):
        engine(fake("s", bad("s")), book=book, only=["nope"])


class Reply:
    def __init__(self, code):
        self.status_code = code


@pytest.mark.parametrize(
    "code,error", [(404, NotFound), (429, Resting), (401, Resting), (302, SourceError), (418, SourceError)]
)
def test_status_codes(code, error):
    with pytest.raises(error):
        Client._check(Reply(code), (404,))


def test_errors_never_contain_the_url(monkeypatch):
    import requests

    def fail(self, method, url, **kwargs):
        raise requests.ConnectionError(f"failed: {url}?api_key=SECRET")

    monkeypatch.setattr("requests.Session.request", fail)
    with pytest.raises(SourceError) as caught:
        Client().request("GET", "https://x.test")
    assert "SECRET" not in str(caught.value) and caught.value.__cause__ is None


def test_pacer_spaces_calls_and_can_be_cancelled():
    pacer, stop = Pacer(60), threading.Event()
    pacer.wait(stop)
    stop.set()
    with pytest.raises(SourceError):
        pacer.wait(stop)


def test_config(tmp_path, monkeypatch):
    path = tmp_path / "hashbat.toml"
    write_template(path)
    assert path.stat().st_mode & 0o077 == 0 and not load(str(path)).keys
    with pytest.raises(FileExistsError):
        write_template(path)
    path.write_text('[keys]\notx = "file"\n[pace]\notx = 3\n')
    assert load().key("otx") == "file" and load().pace == {"otx": 3.0}
    monkeypatch.setenv("HASHBAT_OTX_KEY", "env")
    assert load().key("otx") == "env"
    path.write_text("[keys\n")
    with pytest.raises(ConfigError):
        load()
