import pytest

from hashbat.config import Config
from hashbat.families import FamilyBook
from hashbat.net import Client

BOOK = {
    "win.emotet": {"name": "Emotet", "aliases": ["Geodo", "Heodo"], "actors": ["MUMMY SPIDER"], "about": "A loader."},
    "win.wannacryptor": {
        "name": "WannaCryptor",
        "aliases": ["WannaCry", "Wcry"],
        "actors": ["Lazarus Group"],
        "about": "",
    },
    "elf.mirai": {"name": "Mirai", "aliases": ["Katana"], "actors": [], "about": ""},
    "win.mirai": {"name": "Mirai", "aliases": [], "actors": [], "about": ""},
    "win.agent_x": {"name": "Agent", "aliases": ["Generic"], "actors": [], "about": ""},
}


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """Never read the developer's keys or cache, and never touch the network."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.chdir(tmp_path)

    def refuse(*_, **__):
        raise AssertionError("a test tried to use the network")

    monkeypatch.setattr("requests.Session.request", refuse)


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
        source = cls(Config(keys={cls.key_name: "k3y"}, **config), Client())
        source.calls = calls
        return source

    return build
