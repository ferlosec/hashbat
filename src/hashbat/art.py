"""The mark: a hash and a bat, drawn as pixels so terminal, web and logo all match."""

from __future__ import annotations

from rich.text import Text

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

AMBER = "#f5b83d"
WING = "#8f9bb3"


def _blocks(rows: tuple[str, ...], ink: str, eye: str) -> list[Text]:
    """Pack two pixel rows into each text row with half blocks."""
    colour = {"#": ink, "o": eye}
    lines = []
    for top, bottom in zip(rows[::2], rows[1::2], strict=True):
        line = Text()
        for a, b in zip(top, bottom, strict=True):
            up, down = colour.get(a), colour.get(b)
            if up and down:
                line.append("█" if up == down else "▀", style=up if up == down else f"{up} on {down}")
            elif up or down:
                line.append("▀" if up else "▄", style=up or down)
            else:
                line.append(" ")
        lines.append(line)
    return lines


def banner(version: str, note: str, width: int) -> Text:
    """The mark with its caption underneath. Terminals too narrow for the mark get the caption alone."""
    marks = [
        Text("  ") + mark + Text("  ") + bat
        for mark, bat in zip(_blocks(HASH, AMBER, AMBER), _blocks(BAT, WING, AMBER), strict=True)
    ]
    caption = [
        Text("  hashbat", style="bold") + Text(f" {version}", style="not bold dim"),
        Text("  ping the dark, read the echoes"),
        Text(f"  {note}", style="dim"),
    ]
    art = [*marks, Text()] if max(m.cell_len for m in marks) <= width else []
    return Text("\n").join([*art, *(line for line in caption if line.cell_len <= width), Text()])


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
