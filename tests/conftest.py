import pytest

from hashbat.config import Config
from hashbat.families import FamilyBook
from hashbat.keys import SERVICES, variable
from hashbat.net import Client

# One made-up key in the right format for every service
KEYS = {name: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" for name in SERVICES} | {
    "abuseipdb": "0a" * 40,
    "intezer": "01234567-89ab-cdef-0123-456789abcdef",
    "urlscan": "01234567-89ab-cdef-0123-456789abcdef",
}

BOOK = {
    "win.emotet": {"name": "Emotet", "aliases": ["Geodo", "Heodo"], "actors": ["MUMMY SPIDER"], "about": "A loader."},
    "win.wannacryptor": {
        "name": "WannaCryptor",
        "aliases": ["WannaCry", "Wcry"],
        "actors": ["Lazarus Group"],
        "about": "",
    },
    "elf.mirai": {"name": "Mirai", "aliases": ["Katana"], "actors": [], "about": ""},
    "elf.bashlite": {"name": "Bashlite", "aliases": ["Gafgyt", "Qbot"], "actors": [], "about": ""},
    "win.mirai": {"name": "Mirai", "aliases": [], "actors": [], "about": ""},
    "win.agent_x": {"name": "Agent", "aliases": ["Generic"], "actors": [], "about": ""},
}


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """Never read the developer's keys or cache, and never touch the network."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    for name in SERVICES:
        monkeypatch.delenv(variable(name), raising=False)
    monkeypatch.chdir(tmp_path)

    def refuse(*_, **__):
        raise AssertionError("a test tried to use the network")

    monkeypatch.setattr("requests.Session.request", refuse)


@pytest.fixture
def some_keys():
    return dict(KEYS)


@pytest.fixture
def book():
    return FamilyBook(None, BOOK)


@pytest.fixture
def answer(monkeypatch):
    """Build a source whose HTTP replies are canned. Each URL fragment maps to one JSON body."""

    def build(cls, replies, **config):
        calls = []

        def fake(self, method, url, **kwargs):
            calls.append((method, url, kwargs))
            for fragment, body in replies.items():
                if fragment in url:
                    if isinstance(body, Exception):
                        raise body
                    return body
            raise AssertionError(f"unexpected request to {url}")

        monkeypatch.setattr(Client, "json", fake)
        source = cls(Config(keys=KEYS, **config), Client())
        source.calls = calls
        return source

    return build
