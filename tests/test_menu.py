"""The interactive main menu, driven by typed lines. No network and no real terminal."""

import io
import os
import re
import signal

import pytest
from rich.console import Console

from hashbat import cli, config, menu, setup
from hashbat.cache import Cache
from hashbat.engine import Engine
from hashbat.models import Finding
from hashbat.targets import Target

A = "a1" * 32
B = "b2" * 32
SUSPEND = object()  # typed as Ctrl-Z: the terminal sends SIGTSTP


class Tty(io.StringIO):
    def isatty(self):
        return True


@pytest.fixture
def typed(monkeypatch):
    """A terminal in which the given lines are typed, one per prompt. Returns the prompts shown."""

    def start(*lines, pasted=(), with_line=0):
        """`pasted` arrives together with typed line number `with_line`."""
        prompts, lines, pending = [], iter(lines), []

        def read(prompt):
            prompts.append(re.sub(r"\x1b\[[0-9;]*m|[\x01\x02]", "", prompt))
            line = next(lines)
            if line is SUSPEND:
                # Never raise SIGTSTP unless hashbat handles it, or the test run itself would be suspended.
                assert signal.getsignal(signal.SIGTSTP) is menu._interrupt
                signal.raise_signal(signal.SIGTSTP)
            if isinstance(line, type) and issubclass(line, BaseException):
                raise line
            if len(prompts) - 1 == with_line and pasted:
                pending.append(list(pasted))
            return line

        monkeypatch.setattr("sys.stdin", Tty())
        monkeypatch.setattr(menu, "read_line", read)
        monkeypatch.setattr(menu, "pasted", lambda: pending.pop() if pending else [])
        monkeypatch.setattr(menu, "discard_typed", lambda: None)
        return prompts

    return start


@pytest.fixture
def scored(monkeypatch):
    """An engine that rates everything malicious and remembers what it was asked.

    Lookups run in parallel, so a batch of several is asked in no fixed order.
    """
    asked = []

    def check(self, target, progress=None):
        asked.append(target.value)
        finding = Finding(target.value, comment=target.comment, rating="malicious", score=90)
        finding.kind = target.kind if target.is_host else "file"
        return finding

    monkeypatch.setattr(Engine, "check", check)
    monkeypatch.setattr(Engine, "active", property(lambda self: ["x"]))
    monkeypatch.setattr(cli, "_engine", lambda args: Engine(config.Config(), Cache(None), sources=[]))
    return asked


def test_no_arguments_shows_the_menu_and_q_quits(typed, scored, capsys):
    prompts = typed("q")
    assert cli.main([]) == 0 and prompts == ["hashbat> "]
    out = capsys.readouterr().out
    for key, label in menu.OPTIONS.items():
        assert f"[{key}] {label}" in out
    assert "[h] Help    [q] Quit" in out
    assert not re.search(r"\b[0-9a-f]{32,64}\b", out)  # no example hashes anywhere


def test_option_one_runs_each_line_on_enter_and_stays_there(typed, scored, capsys):
    prompts = typed("1", A, "evil.com", "", "8.8.8.8", "m", "q")
    assert cli.main([]) == 0 and scored == [A, "evil.com", "8.8.8.8"]  # one by one, in order
    assert prompts == ["hashbat> ", "check> ", "check> ", "check> ", "check> ", "check> ", "hashbat> "]
    out = capsys.readouterr().out
    assert "Type or paste hashes, IPs, domains or URLs:" in out and "blank line" not in out
    assert out.count("[1] Check hashes") == 2  # the menu again after 'm'


def test_a_paste_in_the_input_buffer_waits_for_an_empty_line(typed, scored, capsys):
    # A terminal without bracketed paste: the first line returns, the rest is still waiting to be read.
    prompts = typed("1", A, f"and {B}", "", "q", pasted=["evil.com"], with_line=1)
    assert cli.main([]) == 0 and sorted(scored) == sorted([A, B, "evil.com"])
    assert prompts == ["hashbat> ", "check> ", "> ", "> ", "check> "]
    assert "Pasted 2 lines. Paste more, or press Enter on an empty line to run them." in capsys.readouterr().err


def test_a_bracketed_paste_runs_on_the_enter_after_its_last_line_break(typed, scored):
    # Readline holds a bracketed paste until Enter. After a final line break that Enter is on an empty line.
    prompts = typed("1", f"dropper {A}\nthen evil.com\n", "q")
    assert cli.main([]) == 0 and sorted(scored) == sorted([A, "evil.com"])
    assert prompts == ["hashbat> ", "check> ", "check> "]


def test_a_bracketed_paste_without_a_final_line_break_waits_for_an_empty_line(typed, scored):
    prompts = typed("1", f"dropper {A}\nthen evil.com", f"and {B}", "", "q")
    assert cli.main([]) == 0 and sorted(scored) == sorted([A, B, "evil.com"])
    assert prompts == ["hashbat> ", "check> ", "> ", "> ", "check> "]


def test_one_pasted_line_with_its_line_break_runs_at_once(typed, scored):
    prompts = typed("1", f"{A}\n", "m", "q")
    assert cli.main([]) == 0 and scored == [A] and prompts == ["hashbat> ", "check> ", "check> ", "hashbat> "]


def test_a_paste_that_ends_with_an_empty_line_runs_at_once(typed, scored):
    typed("1", f"Incident 7, dropper {A}", "q", pasted=["", f"then {B}", "and evil.com", ""], with_line=1)
    assert cli.main([]) == 0 and sorted(scored) == sorted([A, B, "evil.com"])
    prompts = typed("1", f"{A}\r\n\r\n{B}\n\n", "q")  # blank lines inside a bracketed paste, Windows line ends
    assert cli.main([]) == 0 and prompts == ["hashbat> ", "check> ", "check> "]


def test_an_empty_line_at_the_check_prompt_does_nothing(typed, scored, capsys):
    prompts = typed("1", "", "  ", "q")
    assert cli.main([]) == 0 and scored == [] and prompts == ["hashbat> ", "check> ", "check> ", "check> "]
    assert "Try again" not in capsys.readouterr().err


def test_an_indicator_at_the_main_menu_runs_option_one(typed, scored, capsys):
    prompts = typed(A, B, "q")
    assert cli.main([]) == 0 and scored == [A, B]
    assert prompts == ["hashbat> ", "check> ", "check> "]
    assert "Check hashes, IPs, domains or URLs" in capsys.readouterr().out


def test_nonsense_at_the_menu_is_explained(typed, scored, capsys):
    typed("hello", A[:-1], "q")
    assert cli.main([]) == 0 and scored == []
    said = " ".join(capsys.readouterr().err.split())
    assert "Type a number, h for help, or q to quit." in said and f"That has {len(A) - 1} characters" in said


def test_ctrl_c_goes_back_one_level_and_at_the_menu_quits(typed, scored, capsys):
    prompts = typed("1", KeyboardInterrupt, "6", KeyboardInterrupt, KeyboardInterrupt)
    assert cli.main([]) == 0
    assert prompts == ["hashbat> ", "check> ", "hashbat> ", "history> ", "hashbat> "]


def test_ctrl_z_goes_back_one_level_like_ctrl_c(typed, scored):
    before = signal.getsignal(signal.SIGTSTP)
    prompts = typed("1", SUSPEND, "7", "a", SUSPEND, SUSPEND, "4", "quit")
    assert cli.main([]) == 0
    # check> back to the menu; Source: back to keys>; keys> back to the menu
    assert prompts == ["hashbat> ", "check> ", "hashbat> ", "keys> ", "Source: ", "keys> ", "hashbat> ", "hunt> "]
    assert signal.getsignal(signal.SIGTSTP) is before  # suspending works again once hashbat is done


def test_ctrl_z_during_a_paste_drops_it(typed, scored):
    prompts = typed("1", A, SUSPEND, "q", pasted=["evil.com"], with_line=1)
    assert cli.main([]) == 0 and scored == [] and prompts == ["hashbat> ", "check> ", "> ", "hashbat> "]


def test_ctrl_z_at_the_main_menu_quits_and_explicit_check_handles_it_too(typed, scored):
    typed(SUSPEND)
    assert cli.main([]) == 0
    typed(SUSPEND)
    assert cli.main(["check"]) == 0
    assert signal.getsignal(signal.SIGTSTP) is signal.SIG_DFL


def test_q_quits_from_inside_an_option_and_end_of_input_too(typed, scored):
    typed("4", "quit")
    assert cli.main([]) == 0
    typed("1", EOFError)
    assert cli.main([]) == 0


def test_ctrl_c_during_a_check_returns_to_the_option_and_the_engine_still_works(typed, scored, monkeypatch, capsys):
    stops = []

    def interrupted(self, targets, extra=None):
        self.interrupted = True
        self.engine.client.stop.set()
        stops.append(len(targets))
        return []

    monkeypatch.setattr(cli.Batch, "sweep", interrupted)
    prompts = typed("1", A, "q")
    cli.main([])
    assert stops == [1] and prompts[-1] == "check> " and "Stopped." in capsys.readouterr().err


def test_option_two_hashes_local_files(typed, scored, tmp_path):
    (tmp_path / "s").mkdir()
    (tmp_path / "s" / "one.bin").write_bytes(b"x")
    typed("2", str(tmp_path / "missing"), f"'{tmp_path / 's'}'", "q")
    assert cli.main([]) == 0 and len(scored) == 1 and len(scored[0]) == 64


def test_option_three_extracts_every_kind_of_ioc(typed, scored, tmp_path, capsys):
    (tmp_path / "report.txt").write_text(f"The dropper {A} called hxxp://evil[.]com/gate.php\nalso {A}\n")
    typed("3", str(tmp_path), str(tmp_path / "report.txt"), "q")
    assert cli.main([]) == 0 and sorted(scored) == [A, "http://evil.com/gate.php"]
    captured = capsys.readouterr()
    assert "That is a folder. Use option 2" in captured.err and "Found 1 hash and 1 hosts." in captured.out


def test_option_four_hunts_and_asks_before_checking(typed, scored, monkeypatch, capsys):
    seen = []
    catch = [Target(A, "family match"), Target(B, "family match")]
    monkeypatch.setattr(menu.hunting, "hunt", lambda engine, query, **_: seen.append(query) or (catch, {"otx": "1"}))
    typed("4", "family:Emotet", "n", "imphash:abc", "y", "m", "q")
    assert cli.main([]) == 0 and seen == ["family:Emotet", "imphash:abc"] and sorted(scored) == [A, B]
    assert "family match" in capsys.readouterr().out


def test_option_five_watches_until_ctrl_c(typed, scored, monkeypatch, capsys):
    calls = []

    def run(engine, targets, show, *, every, once, webhook):
        calls.append(([t.value for t in targets], every, once))
        engine.refresh = True
        raise KeyboardInterrupt

    monkeypatch.setattr(menu.watch, "run", run)
    prompts = typed("5", A, "", "soon", A, "", "", "q")
    assert cli.main([]) == 0 and calls == [([A], 21600, False)]
    assert "watch> " in prompts and "Watching 1 indicator every 6h. Ctrl-C stops." in capsys.readouterr().out


def test_option_six_shows_history(typed, scored, monkeypatch, capsys):
    asked = []
    monkeypatch.setattr(cli, "_history", lambda args, out, err: asked.append(args.indicator) or 0)
    typed("6", "evil.com", "m", "q")
    assert cli.main([]) == 0 and asked == ["evil.com"]


def test_option_seven_lists_sources_and_adds_and_removes_keys(typed, scored, monkeypatch, capsys):
    done = []
    monkeypatch.setattr(cli, "_sources", lambda args, out, err: out.print("SOURCES TABLE") or 0)
    monkeypatch.setattr(setup, "put", lambda name, path, out: done.append(("put", name)) or 0)
    monkeypatch.setattr(setup, "drop", lambda name, path, out: done.append(("drop", name)) or 0)
    typed("7", "a", "virustotal", "r", "OTX", "a", "nope", "x", "m", "q")
    assert cli.main([]) == 0 and done == [("put", "virustotal"), ("drop", "otx")]
    captured = capsys.readouterr()
    assert "SOURCES TABLE" in captured.out and "[a] Add or replace a key" in captured.out
    assert "No such source" in captured.err and "Type a, r, g, s or m." in captured.err


def test_option_eight_starts_the_web_interface_and_comes_back(typed, scored, monkeypatch):
    ran = []
    monkeypatch.setattr(cli, "_serve", lambda args, *_: ran.append((args.host, args.port)) or 0)
    typed("8", "q")
    assert cli.main([]) == 0 and ran == [("127.0.0.1", 8338)]


def test_help(typed, scored, capsys):
    typed("h", "q")
    cli.main([])
    out = capsys.readouterr().out
    assert "Ctrl-C" in out and "m, menu" in out and "up arrow" in out


def test_explicit_check_goes_straight_to_the_indicator_prompt(typed, scored):
    prompts = typed(A, "q")
    assert cli.main(["check"]) == 0 and scored == [A] and prompts == ["check> ", "check> "]


def test_arguments_and_pipes_never_show_the_menu(scored, monkeypatch, capsys):
    monkeypatch.setattr(menu, "read_line", lambda prompt: pytest.fail("the menu was shown"))
    assert cli.main([A, "--json"]) == 0 and A in capsys.readouterr().out
    monkeypatch.setattr("sys.stdin", io.StringIO(f"log {B}\n"))  # not a terminal
    assert cli.main([]) == 0 and scored == [A, B]


def test_calm_colours(typed, scored, monkeypatch):
    console = Console(file=io.StringIO(), width=100, force_terminal=True, color_system="truecolor")
    shown = menu.Menu.__new__(menu.Menu)
    shown.out = console
    shown.show()
    text = console.file.getvalue()
    assert not re.search(r"\x1b\[[0-9;]*4[0-9];", text) and "48;" not in text  # no backgrounds
    # The number in the terminal's default colour (39), the label bold (1) in it too: nothing purple or red.
    assert "\x1b[39m  [1] \x1b[0m\x1b[1;39mCheck hashes" in text and "38;2;" not in text


def test_paths_complete_with_tab(tmp_path):
    (tmp_path / "reports").mkdir()
    (tmp_path / "report.txt").write_text("")
    start = str(tmp_path / "rep")
    assert {menu._paths(start, 0), menu._paths(start, 1), menu._paths(start, 2)} == {
        str(tmp_path / "report.txt"), str(tmp_path / "reports") + "/", None,
    }  # fmt: skip
    assert menu._words(["virustotal", "otx"])("vi", 0) == "virustotal"


def test_the_rest_of_a_paste_is_read_raw_from_the_terminal(monkeypatch):
    """Bytes that arrived while readline had the terminal in raw mode end in bare carriage returns."""
    termios = pytest.importorskip("termios")
    leader, follower = os.openpty()
    with open(follower, encoding="utf-8", closefd=True) as terminal:
        raw = termios.tcgetattr(follower)
        raw[0] &= ~termios.ICRNL  # as readline leaves it: \r is not turned into \n
        raw[3] &= ~termios.ICANON
        termios.tcsetattr(follower, termios.TCSANOW, raw)
        os.write(leader, b"\x1b[200~second\rthird\r\nlast without a line end")
        canonical = termios.tcgetattr(follower)  # readline is done: line mode again, still without ICRNL
        canonical[3] |= termios.ICANON
        termios.tcsetattr(follower, termios.TCSADRAIN, canonical)
        monkeypatch.setattr("sys.stdin", terminal)
        assert menu.pasted() == ["second", "third", "last without a line end"]
        assert termios.tcgetattr(follower)[3] & termios.ICANON  # the terminal is left as it was
        assert menu.pasted() == []
    os.close(leader)
