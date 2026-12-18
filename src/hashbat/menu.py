"""The interactive main menu, shown when hashbat runs in a terminal with nothing to do.

Each option asks only for what it needs, then returns to its own prompt after every result.
One indicator runs as soon as Enter is pressed. A multi-line paste waits for an empty line, then
runs as one batch. 'm' or 'menu' goes back to the main menu, 'q' quits from anywhere, and Ctrl-C at a
prompt goes back one level. Ctrl-Z does the same instead of suspending hashbat. Input history
(up arrow) lasts for the session, and paths complete with Tab.

Colours follow the result view: no backgrounds, labels bold, numbers in the default colour.
Command-line use is untouched: the menu only appears when hashbat has no input and stdin is a terminal.
"""

from __future__ import annotations

import argparse
import contextlib
import glob
import os
import re
import select
import signal
import sys
import threading
from collections.abc import Callable, Iterator
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

from rich.console import Console
from rich.text import Text

from . import config, keys, localfile, palette, render, setup, watch
from . import hunt as hunting
from .models import Finding
from .targets import Target, complaint, extract

if TYPE_CHECKING:
    from .cli import Batch

try:  # Windows has no readline. The menu works without it, minus history and Tab.
    import readline
except ImportError:  # pragma: no cover
    readline = None  # type: ignore[assignment]

OPTIONS = {
    "1": "Check hashes, IPs, domains or URLs",
    "2": "Check local files or a folder of samples",
    "3": "Extract and check IOCs from a report or log file",
    "4": "Hunt samples (family, imphash, YARA rule, actor)",
    "5": "Watch indicators and report changes",
    "6": "History of an indicator",
    "7": "Sources and API keys",
    "8": "Start the web interface",
}
QUIT = ("q", "quit", "exit")
MENU = ("m", "menu")
HELP = ("h", "help", "?")
SHOWN_CATCH = 20  # hunt matches listed before asking whether to check them


class Back(Exception):
    """Ctrl-C at a prompt: go back one level."""


class ToMenu(Exception):
    """'m' or 'menu': straight back to the main menu."""


class Quit(Exception):
    """'q', or the end of input: leave hashbat."""


def read_line(prompt: str) -> str:
    """One line from the user. Kept apart so tests can type into it."""
    return input(prompt)


def pasted() -> list[str]:
    """Lines already waiting in the terminal, so a pasted list or report is read as one batch.

    Readline returns at the first line end and the rest of a paste stays in the input buffer. Those
    bytes arrived while readline had the terminal in raw mode, so their line ends are bare carriage
    returns that a normal line read would wait past. Read them as raw bytes instead.
    """
    try:
        import termios

        fd = sys.stdin.fileno()
        saved = termios.tcgetattr(fd)
    except (ImportError, OSError, ValueError, AttributeError):  # Windows, or not a real terminal
        return _waiting_lines()
    raw = termios.tcgetattr(fd)
    raw[3] &= ~(termios.ICANON | termios.ECHO)
    raw[6][termios.VMIN], raw[6][termios.VTIME] = 0, 0
    data = b""
    try:
        termios.tcsetattr(fd, termios.TCSANOW, raw)
        while select.select([fd], [], [], 0.05)[0] and (chunk := os.read(fd, 65536)):
            data += chunk
    except OSError:
        pass
    finally:
        termios.tcsetattr(fd, termios.TCSANOW, saved)
    text = data.decode(errors="replace").replace("\x1b[200~", "").replace("\x1b[201~", "")
    lines = re.split(r"\r\n|\r|\n", text)
    if lines[-1] == "":
        lines.pop()
    return lines


def _waiting_lines() -> list[str]:
    lines: list[str] = []
    try:
        while select.select([sys.stdin], [], [], 0.05)[0] and (line := sys.stdin.readline()):
            lines.append(line.rstrip("\r\n"))
    except (OSError, ValueError):  # no such thing on this platform, for example the Windows console
        pass
    return lines


def discard_typed() -> None:
    """Drop keys pressed before the prompt was there, so that it always opens empty."""
    try:
        import termios

        termios.tcflush(sys.stdin, termios.TCIFLUSH)
    except (ImportError, OSError, ValueError):  # Windows, or not a real terminal
        pass


def _paths(text: str, state: int) -> str | None:
    """Tab completion for file and folder names, with ~ understood."""
    matches = sorted(glob.glob(os.path.expanduser(text) + "*"))
    matches = [m + os.sep if os.path.isdir(m) else m for m in matches]
    if text.startswith("~"):
        home = os.path.expanduser("~")
        matches = ["~" + m[len(home) :] for m in matches]
    return matches[state] if state < len(matches) else None


def _words(words: list[str]) -> Callable[[str, int], str | None]:
    def complete(text: str, state: int) -> str | None:
        matches = [w for w in words if w.startswith(text.lower())]
        return matches[state] if state < len(matches) else None

    return complete


@contextlib.contextmanager
def completing(complete: Callable[[str, int], str | None] | None) -> Iterator[None]:
    """Tab completes with `complete` for the length of one prompt."""
    if readline is None or complete is None:
        yield
        return
    readline.set_completer(complete)
    try:
        yield
    finally:
        readline.set_completer(None)


def _setup_readline() -> None:
    if readline is None:
        return
    readline.set_history_length(500)
    readline.set_completer_delims(" \t\n;")
    # macOS ships libedit in place of GNU readline, and it binds keys in its own syntax.
    libedit = "libedit" in (readline.__doc__ or "")
    readline.parse_and_bind("bind ^I rl_complete" if libedit else "tab: complete")
    if not libedit:  # a multi-line paste then arrives as one piece, however fast it was typed
        readline.parse_and_bind("set enable-bracketed-paste on")


def _interrupt(signum: int, frame: object) -> None:
    raise KeyboardInterrupt


@contextlib.contextmanager
def suspend_is_interrupt() -> Iterator[None]:
    """Ctrl-Z behaves like Ctrl-C while the menu runs: back one level, never a stopped job.

    Windows has no SIGTSTP, and signal handlers can only be set from the main thread.
    """
    stop = getattr(signal, "SIGTSTP", None)
    if stop is None or threading.current_thread() is not threading.main_thread():
        yield
        return
    previous = signal.signal(stop, _interrupt)
    try:
        yield
    finally:
        signal.signal(stop, previous)


class Menu:
    def __init__(self, batch: Batch, extra: Callable[[Finding], None] | None, serve: Callable[[], int]) -> None:
        self.batch = batch
        self.out, self.err = batch.out, batch.err
        self.extra = extra
        self.serve = serve
        self.handlers: dict[str, tuple[Callable[[], None], Callable[[], None]]] = {
            "1": (self._check_intro, self._check),
            "2": (self._samples_intro, self._samples),
            "3": (self._report_intro, self._report),
            "4": (self._hunt_intro, self._hunt),
            "5": (self._watch_intro, self._watch),
            "6": (self._history_intro, self._history),
            "7": (self._keys_intro, self._keys),
        }

    # --- reading -------------------------------------------------------------------------------------------

    def _prompt(self, label: str) -> str:
        """The prompt as the terminal should print it. Readline needs colour codes marked as invisible."""
        with self.out.capture() as captured:
            self.out.print(Text(label, style=palette.ACCENT), end="")
        text = captured.get()
        return re.sub(r"(\x1b\[[0-9;]*m)", "\x01\\1\x02", text) if readline is not None else text

    def ask(self, label: str, complete: Callable[[str, int], str | None] | None = None) -> list[str]:
        """The lines typed or pasted at one prompt. Understands q, m and Ctrl-C."""
        try:
            with completing(complete):
                first = read_line(self._prompt(label))
        except KeyboardInterrupt:
            self.out.print()
            raise Back from None
        except EOFError:
            self.out.print()
            raise Quit from None
        # With bracketed paste, a multi-line paste comes back as one string once Enter is pressed. If the paste
        # ended with a line break, that Enter was on an empty line, so the empty last item stays: it ends the batch.
        typed = first.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        if len(typed) == 2 and typed[1] == "":  # one pasted line with its line break is still one line
            typed.pop()
        rest = pasted()
        for line in rest:  # they arrived while nothing echoed them, so show what was taken
            self.out.print(Text(line), soft_wrap=True)
        lines = [*typed, *rest] or [""]
        word = lines[0].strip().lower() if len(lines) == 1 else ""
        if word in QUIT:
            raise Quit
        if word in MENU:
            raise ToMenu
        return lines

    def ask_one(self, label: str, complete: Callable[[str, int], str | None] | None = None) -> str:
        return self.ask(label, complete)[0].strip()

    def ask_batch(self, label: str) -> list[str]:
        """One indicator runs as soon as Enter is pressed. A multi-line paste waits for a blank line,
        so that it can arrive in several pieces, then runs as one batch."""
        lines = self.ask(label)
        if len(lines) == 1 or not any(line.strip() for line in lines):
            return [line for line in lines if line.strip()]
        while lines[-1].strip():  # a paste that did not end with a blank line
            count = sum(bool(line.strip()) for line in lines)
            self.note(f"Pasted {count} lines. Paste more, or press Enter on an empty line to run them.")
            lines += self.ask("> ")
        return [line for line in lines if line.strip()]

    def ask_list(self, label: str) -> list[str]:
        """Lines until a blank one. A pasted block arrives whole, blank lines and all."""
        lines: list[str] = []
        while True:
            got = self.ask(label if not lines else "> ")
            lines += got
            if any(line.strip() for line in lines) and not got[-1].strip():
                return [line for line in lines if line.strip()]
            if not any(line.strip() for line in lines):
                lines = []

    def note(self, text: str, style: str = "dim") -> None:
        self.err.print(Text(render.clean(text, 600), style=style), soft_wrap=True)

    def say(self, text: str) -> None:
        self.out.print(Text(text, style="bold"), soft_wrap=True)

    # --- the main menu -------------------------------------------------------------------------------------

    def show(self) -> None:
        for key, label in OPTIONS.items():
            self.out.print(Text(f"  [{key}] ", style="default").append(label, style="bold"))
        self.out.print(Text("  [h] ", style="default").append("Help", style="bold").append("    [q] ").append(
            "Quit", style="bold"
        ))  # fmt: skip
        self.out.print()

    def help(self) -> None:
        self.out.print(Text("\n  Using the menu", style="bold"))
        for keys_, text in (
            ("1-8", "pick an option. Each one asks only for what it needs"),
            ("indicator", "a hash, IP, domain or URL typed at the main menu is checked right away"),
            ("m, menu", "back to the main menu from any prompt"),
            ("q, quit", "leave hashbat from any prompt"),
            ("Ctrl-C", "go back one level, or stop a check that is running. Ctrl-Z does the same"),
            ("paste", "several lines at the check prompt, then Enter on an empty line to run them all"),
            ("up arrow", "earlier input from this session"),
            ("Tab", "complete file and folder names"),
        ):
            self.out.print(Text(f"  {keys_:<10}", style="bold").append(text, style="default"))
        self.out.print(Text("\n  Every option is also a command for scripts: run 'hashbat -h'.\n"), soft_wrap=True)

    def run(self, start: str = "") -> int:
        """The main menu, or with `start` that option alone. Returns hashbat's exit code."""
        _setup_readline()
        discard_typed()
        with suspend_is_interrupt():
            return self._run(start)

    def _run(self, start: str) -> int:
        try:
            if start:
                with contextlib.suppress(Back, ToMenu):
                    self.option(start)
                return self.batch.finish(len(self.batch.findings))
            self.show()
            while True:
                try:
                    lines = self.ask("hashbat> ")
                except Back:  # Ctrl-C at the main menu: there is no level above it
                    break
                except ToMenu:
                    self.show()
                    continue
                choice = lines[0].strip().lower() if len(lines) == 1 else ""
                try:
                    self.pick(choice, lines)
                except (Back, ToMenu):
                    self.out.print()
                    self.show()
        except Quit:
            pass
        return self.batch.finish(len(self.batch.findings))

    def pick(self, choice: str, lines: list[str]) -> None:
        if choice in self.handlers:
            self.option(choice)
        elif choice == "8":
            self.serve()
            self.show()
        elif choice in HELP:
            self.help()
        elif not any(line.strip() for line in lines):
            self.show()
        elif targets := self.indicators(lines):  # pasted straight at the menu: option 1 on it
            self.say(f"\n{OPTIONS['1']}")
            self.check(targets)
            self._check_intro()
            self.option("1", intro=False)
        else:
            self.note(self.why_not(lines) + " Type a number, h for help, or q to quit.")

    def option(self, key: str, *, intro: bool = True) -> None:
        """Run one option again and again until the user goes back."""
        welcome, once = self.handlers[key]
        if intro:
            self.say(f"\n{OPTIONS[key]}")
            welcome()
        while True:
            try:
                once()
            except KeyboardInterrupt:  # during work, not at a prompt: stay with this option
                self.out.print()
                self.batch.interrupted = True
                self.settle()

    # --- shared ---------------------------------------------------------------------------------------------

    @staticmethod
    def indicators(lines: list[str]) -> list[Target]:
        """Every hash, IP, domain and URL in some lines, once each and in order."""
        typed = [line for line in lines if line.strip()]
        found = extract(typed, hosts=True, sure=all(" " not in line.strip() for line in typed))
        return list({t.value: t for t in found}.values())

    @staticmethod
    def why_not(lines: list[str]) -> str:
        typed = [line.strip() for line in lines if line.strip()]
        if len(typed) == 1:
            # Something long and hex was meant as a hash, so explain it as one.
            meant_hash = re.fullmatch(r"[0-9a-fA-F]{16,}|[0-9a-zA-Z]{30,70}", typed[0]) is not None
            reason = complaint(typed[0], hosts=not meant_hash)
            return f"{reason[0].upper()}{reason[1:]}"
        return "No hashes, IP addresses, domains or URLs found in that."

    def check(self, targets: list[Target]) -> None:
        batch = self.batch
        found = batch.sweep(targets, self.extra)
        if batch.args.follow and not batch.interrupted:
            batch.follow(found)
        self.settle()

    def settle(self) -> None:
        """After a Ctrl-C the engine stops every request. The next check needs it running again."""
        batch = self.batch
        if batch.interrupted:
            self.note("Stopped.", palette.WARN)
            batch.interrupted = False
        batch.engine.client.stop.clear()

    def path(self, label: str) -> Path | None:
        name = self.ask_one(label, _paths).strip("'\"")
        if not name:
            return None
        path = Path(name).expanduser()
        if not path.exists():
            self.note(f"No such file or folder: {name}")
            return None
        return path

    # --- the options ---------------------------------------------------------------------------------------

    def _check_intro(self) -> None:
        self.out.print("Type or paste hashes, IPs, domains or URLs:")

    def _check(self) -> None:
        lines = self.ask_batch("check> ")
        if not lines:
            return
        if targets := self.indicators(lines):
            self.check(targets)
        else:
            self.note(self.why_not(lines) + " Try again.")

    def _samples_intro(self) -> None:
        self.out.print("Path to a file or a folder of samples. They are hashed here, nothing is uploaded:")

    def _samples(self) -> None:
        if (root := self.path("path> ")) is None:
            return
        targets = list(localfile.scan(root))
        if not targets:
            self.note("No files in there.")
            return
        self.check(targets)

    def _report_intro(self) -> None:
        self.out.print("Path to a report or log file. Any layout works:")

    def _report(self) -> None:
        if (path := self.path("file> ")) is None:
            return
        if path.is_dir():
            self.note("That is a folder. Use option 2 for a folder of samples.")
            return
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                targets = list({t.value: t for t in extract(handle, hosts=True)}.values())
        except OSError as exc:
            self.note(f"Cannot read {path}: {exc.strerror}.")
            return
        if not targets:
            self.note("No hashes, IP addresses, domains or URLs found in that file.")
            return
        hashes = sum(not t.is_host for t in targets)
        self.say(f"Found {hashes} hash{'es' * (hashes != 1)} and {len(targets) - hashes} hosts.")
        self.check(targets)

    def _hunt_intro(self) -> None:
        self.out.print("Hunt for family:NAME, imphash:VALUE, yara:RULE, actor:NAME, an ATT&CK id or a word:")

    def _hunt(self) -> None:
        query = self.ask_one("hunt> ")
        if not query:
            return
        try:
            with self.err.status(f"hunting for {render.clean(query, 80)}…"):
                targets, notes = hunting.hunt(self.batch.engine, query, limit=100)
        except (ValueError, KeyboardInterrupt) as exc:
            self.note(str(exc) or "Stopped.")
            self.settle()
            return
        for source, text in notes.items():
            self.note(f"{source}: {text}")
        if not targets:
            self.note("Nothing found.", palette.ERROR)
            return
        for target in targets[:SHOWN_CATCH]:
            self.out.print(Text(target.value).append(f"  {render.clean(target.comment, 100)}", style="dim"))
        if len(targets) > SHOWN_CATCH:
            self.out.print(Text(f"+{len(targets) - SHOWN_CATCH} more", style="dim"))
        try:
            answer = self.ask_one(f"Check all {len(targets)}? (y/n) ").lower()
        except Back:
            return
        if answer in ("y", "yes"):
            self.check(targets)

    def _watch_intro(self) -> None:
        self.out.print("Paste indicators to watch (one per line, blank line to start):")

    def _watch(self) -> None:
        targets = self.indicators(self.ask_list("watch> "))
        if not targets:
            self.note("No hashes, IP addresses, domains or URLs found in that. Try again.")
            return
        try:
            text = self.ask_one("Check every (30m, 6h, 1d; Enter for 6h): ") or "6h"
            every = watch.period(text)
        except Back:
            return
        except ValueError as exc:
            self.note(f"{exc}. Try again.")
            return
        engine = self.batch.engine
        webhook = engine.config.webhook if engine.config.webhook.startswith("https://") else ""
        self.say(f"Watching {len(targets)} indicator{'s' * (len(targets) != 1)} every {text}. Ctrl-C stops.")
        refresh = engine.refresh
        try:
            watch.run(engine, targets, lambda found: report(self.out, found), every=every, once=False, webhook=webhook)
        except KeyboardInterrupt:
            self.out.print()
        finally:
            engine.refresh = refresh  # watching asks afresh, the rest of the session may use the cache
            engine.client.stop.clear()

    def _history_intro(self) -> None:
        self.out.print("Hash, IP, domain or URL you have checked before:")

    def _history(self) -> None:
        from .cli import _history

        value = self.ask_one("history> ")
        if not value:
            return
        args = argparse.Namespace(**vars(self.batch.args))
        args.indicator = value
        try:
            _history(args, self.out, self.err)
        except ValueError as exc:
            self.note(f"{str(exc)[0].upper()}{str(exc)[1:]}. Try again.")

    def _keys_intro(self) -> None:
        from .cli import _as_command, _sources

        _sources(_as_command("sources", self.batch.args), self.out, self.err)
        self.out.print()
        self._key_choices()

    def _key_choices(self) -> None:
        line = Text("  ")
        for key, label in (("a", "Add or replace a key"), ("r", "Remove a key"), ("g", "Guided setup of free keys"),
                           ("s", "Show keys"), ("m", "Menu")):  # fmt: skip
            line.append(f"[{key}] ", style="default").append(label, style="bold").append("    ")
        self.out.print(line)

    def _keys(self) -> None:
        path = config.locate(self.batch.args.config)
        choice = self.ask_one("keys> ").lower()
        try:
            if choice == "a":
                name = setup.resolve(self.ask_one("Source: ", _words(list(keys.SERVICES))))
                changed = setup.put(name, path, self.out) == 0
            elif choice == "r":
                name = setup.resolve(self.ask_one("Source: ", _words(list(keys.SERVICES))))
                changed = setup.drop(name, path, self.out) == 0
            elif choice == "g":
                changed = setup.init(path, self.out) == 0
            elif choice == "s":
                setup.show(path, config.load(self.batch.args.config), self.out)
                changed = False
            else:
                if choice:
                    self.note("Type a, r, g, s or m.")
                self._key_choices()
                return
        except Back:
            return
        except (ValueError, config.ConfigError) as exc:
            self.note(f"{str(exc)[0].upper()}{str(exc)[1:]}.")
            return
        if changed:
            self.reload()
        self._key_choices()

    def reload(self) -> None:
        """Pick up changed keys: a fresh engine, same session and results."""
        from .cli import _announce, _engine

        batch = self.batch
        batch.engine.close()
        batch.engine = _engine(batch.args)
        _announce(batch.engine, self.err)
        self.note(batch.engine.readiness())


def report(out: Console, findings: list[Finding]) -> None:
    """One round of watching: a count, then only what changed."""
    changed = [f for f in findings if f.change]
    stamp = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M")
    out.print(Text(f"{stamp}  {len(findings)} checked, {len(changed)} changed", style="bold"))
    for number, finding in enumerate(changed, 1):
        render.card(out, finding, number, len(changed))
