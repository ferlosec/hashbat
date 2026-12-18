"""Adding, listing and removing API keys: 'hashbat init' and 'hashbat keys'.

A key is typed without echo, checked, tried once, and from then on only shown masked.
"""

from __future__ import annotations

import getpass
import re
import sys
from pathlib import Path

from rich.console import Console
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from . import config, keys, palette
from .net import Client, KeyRejected, NotFound, QuotaReached, SourceError
from .sources import FILE_SOURCES, HOST_SOURCES, build

GOOD, REJECTED, UNSURE = "good", "rejected", "unsure"


def _say(out: Console, text: str, style: str = "") -> None:
    """An indented remark. Wrapped lines keep the indent."""
    out.print(Padding(Text(text, style=style), (0, 0, 0, 7), expand=False))


def _settings(path: Path) -> config.Config:
    return config.load(path) if path.is_file() else config.Config()


def try_key(name: str, key: str, settings: config.Config) -> tuple[str, str]:
    """Make one call with a key. Returns how it went, and a word on why."""
    keys.guard(key)
    client = Client(timeout=settings.timeout, proxy=settings.proxy, ca_bundle=settings.ca_bundle)
    client.secrets = [key]
    source = next(cls for cls in (*FILE_SOURCES, *HOST_SOURCES) if cls.key_name == name)(settings, client)
    source.key, source.trouble = key, ""  # the one just typed, whatever the settings hold
    try:
        source.probe()
    except (NotFound, QuotaReached):  # both are answers that a wrong key would not get
        pass
    except KeyRejected:
        return REJECTED, ""
    except SourceError as exc:
        return UNSURE, keys.redact(str(exc))
    except Exception as exc:  # it answered, only not in the way we know
        return UNSURE, f"could not read the reply ({type(exc).__name__})"
    return GOOD, ""


def _read(prompt: str) -> str:
    """One line without echo, or the next line of a pipe."""
    text = getpass.getpass(prompt) if sys.stdin.isatty() else sys.stdin.readline()
    return text.strip().strip("\"'").strip()


def _ask(name: str, settings: config.Config, out: Console) -> str:
    """Ask until there is a usable key or an empty line."""
    service = keys.SERVICES[name]
    while key := _read("       Key: "):
        if problem := keys.check(name, key):
            _say(out, f"That does not look like a key for {service.title}: {problem}.", palette.ERROR)
        else:
            with out.status("       testing it…"):
                outcome, why = try_key(name, key, settings)
            if outcome == GOOD:
                _say(out, "It works.", palette.OK)
                return key
            if outcome == UNSURE:
                _say(out, f"Kept, but it could not be tested: {why}.", palette.WARN)
                return key
            _say(out, f"{service.title} rejected that key.", palette.ERROR)
        _say(out, "Try again, or press Enter to skip.", "dim")
    return ""


def _introduce(name: str, out: Console, lead: str) -> None:
    service = keys.SERVICES[name]
    out.print(Text(f"  {lead:<3}  ", style="dim").append(service.title, style="bold"))
    _say(out, service.adds[0].upper() + service.adds[1:])
    out.print(Text(f"       Sign up: {service.signup}"), soft_wrap=True)
    if service.find != service.signup:
        out.print(Text(f"       Your key: {service.find}", style="dim"), soft_wrap=True)


def init(path: Path, out: Console) -> int:
    """Walk through the main free keys. Each is saved at once, so stopping halfway loses nothing."""
    settings = _settings(path)
    existed = path.is_file()
    out.print(Text("\n  Free API keys, one at a time. Paste a key, or press Enter to skip."))
    out.print(Text("  Nothing shows while you type. hashbat works without any of them.\n", style="dim"))
    added = 0
    for number, name in enumerate(keys.MAIN, 1):
        _introduce(name, out, f"{number}/{len(keys.MAIN)}")
        origin, held = settings.origin(name), keys.mask(settings.key(name))
        if origin == "environment":
            _say(out, f"Already set by {keys.variable(name)} ({held}).\n", "dim")
            continue
        if origin:
            _say(out, f"Already set ({held}). Press Enter to keep it.", "dim")
        try:
            key = _ask(name, settings, out)
        except (EOFError, KeyboardInterrupt):
            out.print(Text("\n  Stopped.\n"))
            break
        if key:
            config.store_key(path, name, key)
            added += 1
            _say(out, f"Saved as {keys.mask(key)}.\n")
        else:
            _say(out, f"{'Kept' if origin else 'Skipped'}.\n", "dim")
    if not path.is_file():
        config.write_template(path)
    settings = _settings(path)
    ready = sum(source.ready for source in build(settings, Client())[0])
    total = f"{added} key{'s' * (added != 1)} added" if added else "No keys added"
    done = f"  {total}. {ready} sources are ready to check hashes."
    out.print(Text(done, style="bold"))
    if added or not existed:
        out.print(Text(f"  Settings are in {path}, readable only by you."), soft_wrap=True)
    out.print(Text("  See your keys with 'hashbat keys'. Add others with 'hashbat keys set <source>'.", style="dim"))
    return 0


def _plain(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def resolve(word: str) -> str:
    """The [keys] entry behind a source name. The word is not repeated in errors, as it could be a pasted key."""
    known = {_plain(name): name for name in keys.SERVICES}
    known.update({_plain(service.title): name for name, service in keys.SERVICES.items()})
    known.update({_plain(cls.name): cls.key_name for cls in (*FILE_SOURCES, *HOST_SOURCES) if cls.key_name})
    if found := known.get(_plain(word)):
        return found
    if word.lower() in keys.KEYLESS:
        raise ValueError(f"{word.lower()} needs no key")
    raise ValueError(f"no such source. Choose from: {', '.join(keys.SERVICES)}")


def show(path: Path, settings: config.Config, out: Console) -> int:
    """List every key that hashbat can use, masked."""
    table = Table(box=None, padding=(0, 2), header_style="dim")
    for heading in ("", "source", "key", "from", "free"):
        table.add_column(heading, no_wrap=heading in ("source", "key"))
    for name, service in keys.SERVICES.items():
        key, origin = settings.key(name), settings.origin(name)
        if not key:
            mark, shown = Text("–", style="dim"), Text("not set", style="dim")
        elif keys.check(name, key):
            mark, shown = Text("×", style=palette.ERROR), Text(f"{keys.mask(key)} wrong format", style=palette.ERROR)
        else:
            mark, shown = Text("●", style=palette.OK), Text(keys.mask(key))
        table.add_row(mark, name, shown, Text(origin), Text(service.free, style="dim"))
    out.print(table)
    count = sum(bool(settings.key(name)) for name in keys.SERVICES)
    where = f"Config file: {path}" if path.is_file() else "No config file yet. Run 'hashbat init' to create one"
    out.print(Text(f"\n  {count} of {len(keys.SERVICES)} set. {where}."), soft_wrap=True)
    return 0


def put(name: str, path: Path, out: Console) -> int:
    settings = _settings(path)
    _introduce(name, out, "")
    if not (key := _ask(name, settings, out)):
        _say(out, "Nothing changed.")
        return 1
    config.store_key(path, name, key)
    out.print(Text(f"       Saved as {keys.mask(key)} in {path}."), soft_wrap=True)
    if settings.origin(name) == "environment":
        _say(out, f"{keys.variable(name)} is set too, and wins over this one.", palette.WARN)
    return 0


def drop(name: str, path: Path, out: Console) -> int:
    settings = _settings(path)
    held = name in settings.keys
    if held:
        config.store_key(path, name, "")
    out.print(Text(f"Removed {name} from {path}." if held else f"{name} is not set in {path}."), soft_wrap=True)
    if settings.origin(name) == "environment":
        out.print(Text(f"{keys.variable(name)} still sets it. Unset that too.", style=palette.WARN))
    return 0 if held else 1
