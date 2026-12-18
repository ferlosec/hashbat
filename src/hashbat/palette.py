"""The one place colours are chosen.

Purple is the interface colour: prompts, menu numbers, status marks, buttons, links and the logo.
Verdicts and outcomes keep colours that carry meaning: red is malicious or failed, amber is
suspicious or a warning, green is clean or working, blue is unknown or inconclusive.
"""

from __future__ import annotations

# The interface
PURPLE = "#a78bfa"
ACCENT = f"bold {PURPLE}"
DUSK = "#3b3550"  # the label chips
WING = "#8f9bb3"  # the bat's wings in the logo

# Meaning
RED = "#ff6b78"
AMBER = "#f5b83d"
GREEN = "#52b788"
BLUE = "#8fb8de"
GREY = "#4a5266"

ERROR = RED
WARN = AMBER
OK = GREEN
BAND = {
    "malicious": "bold white on #c22f3d",
    "suspicious": "bold black on #f5b83d",
    "clean": "bold black on #52b788",
    "inconclusive": "bold black on #56c8d8",
    "unknown": "bold black on #56c8d8",
}
STANCE = {"malicious": RED, "suspicious": AMBER, "benign": GREEN, "neutral": BLUE}
TAG = {"good": "bold black on #52b788", "bad": "bold white on #c22f3d", "odd": "bold black on #f5b83d"}
