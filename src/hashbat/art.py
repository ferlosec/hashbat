"""The mark: a hash and a bat, in plain ASCII for the terminal and as pixels for the web page and logo."""

from __future__ import annotations

import os

from rich.console import Console
from rich.text import Text

from . import __author__
from .palette import ACCENT, PURPLE, WING

WHAT = "online checker for file hashes"
SLOGAN = "ping the dark, read the echoes"

# 7-bit ASCII only, so that it survives every terminal, font and code page
BANNER = (
    r"   _  _       __          __",
    r" _| || |_    /  \_/\__/\_/  \       __               __    __          __",
    r"|_  __  _|  /__   (o  o)   __\     / /_  ____ ______/ /_  / /_  ____ _/ /_",
    r" _| || |_      \_/  \/  \_/       / __ \/ __ `/ ___/ __ \/ __ \/ __ `/ __/",
    r"|_  __  _|          ''           / / / / /_/ (__  ) / / / /_/ / /_/ / /_",
    r"  |_||_|                        /_/ /_/\__,_/____/_/ /_/_.___/\__,_/\__/",
)
HASH_END, BAT_END = 10, 32  # columns where the hash sign and the bat stop
ART_WIDTH, CAPTION_WIDTH = 76, 50  # narrowest windows for the whole banner, and for its text alone

# The pixel version
HASH = (
    "..##..##..",
    "..##..##..",
    "##########",
    "##########",
    "..##..##..",
    "..##..##..",
    "##########",
    "##########",
    "..##..##..",
    "..##..##..",
)

# 'o' marks the eyes
BAT = (
    "..........#...#..........",
    "...#......##.##......#...",
    "..##......#####......##..",
    ".####....##o#o##....####.",
    ".#######################.",
    "#########################",
    "####.###.#######.###.####",
    "##...##...#####...##...##",
    "#.....#....###....#.....#",
    "............#............",
)

AMBER = PURPLE  # the logo's ink: the one accent colour


def banner(version: str, ready: str, width: int, *, plain: bool = False) -> Text | None:
    """The ASCII banner with its two lines of text. Narrow windows get the text alone, or nothing at all."""
    if width < CAPTION_WIDTH:
        return None

    def ink(style: str) -> str:
        return "" if plain else style

    lines = []
    if width >= ART_WIDTH:
        for row in BANNER:
            lines.append(Text(row))  # the terminal's own default colour, usually white
        lines.append(Text())
    lines.append(Text.assemble("  ", ("hashbat", ink("bold")), f" | {WHAT}"))
    lines.append(Text.assemble("  ", (SLOGAN, ink("italic"))))
    lines.append(Text.assemble("  ", (f"v{version}", ink(PURPLE)), f" | {__author__}"))
    lines.append(Text.assemble("  ", ("[+]", ink(ACCENT)), f" {ready}"))
    return Text("\n").join([*lines, Text()])


def ascii_html() -> str:
    """The ASCII art for HTML pages, escaped, in the page's own text colour like in a terminal."""
    rows = "\n".join(BANNER).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return f'<pre class="art" aria-label="hashbat">{rows}</pre>'


def show(out: Console, version: str, ready: str) -> None:
    """Print the banner, but only to a real terminal and only if the user has not turned it off."""
    if not out.file.isatty() or os.environ.get("HASHBAT_NO_BANNER", "") not in ("", "0"):
        return
    if (art := banner(version, ready, out.width, plain=out.no_color)) is not None:
        out.print(art)


def svg(pixel: int = 12, ink: str = AMBER, wing: str = WING) -> str:
    """The same mark as a standalone SVG."""
    gap = 2
    width = (len(HASH[0]) + gap + len(BAT[0])) * pixel
    rects = []
    for rows, shift, body in ((HASH, 0, ink), (BAT, len(HASH[0]) + gap, wing)):
        for y, row in enumerate(rows):
            for x, cell in enumerate(row):
                if cell != ".":
                    rects.append(
                        f'<rect x="{(x + shift) * pixel}" y="{y * pixel}" width="{pixel}" height="{pixel}" '
                        f'fill="{ink if cell == "o" else body}"/>'
                    )
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {len(BAT) * pixel}" '
        f'shape-rendering="crispEdges" role="img" aria-label="hashbat">' + "".join(rects) + "</svg>\n"
    )


def status(note: str) -> Text:
    """A status line under the banner, such as how many indicators are being processed."""
    return Text("[+] ", style=ACCENT).append(note, style="default")
