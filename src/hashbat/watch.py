"""Asking again later, and only speaking up when an answer has changed."""

from __future__ import annotations

import re
from collections.abc import Callable

from .engine import Engine
from .models import Finding
from .net import Client, NotFound, SourceError
from .render import clean, defang
from .targets import Target

UNITS = {"m": 60, "h": 3600, "d": 86400}


def period(text: str) -> int:
    """Seconds in '30m', '6h' or '1d'."""
    match = re.fullmatch(r"(\d+)([mhd])", text.strip().lower())
    if not match or int(match[1]) == 0:
        raise ValueError(f"'{text}' is not a period such as 30m, 6h or 1d")
    return max(300, int(match[1]) * UNITS[match[2]])


def notify(client: Client, url: str, changed: list[Finding]) -> None:
    """Post to a chat webhook. Slack, Teams and Mattermost read `text`, Discord reads `content`."""
    lines = [f"hashbat: {len(changed)} change{'s' * (len(changed) != 1)}"]
    for finding in changed[:20]:
        name = finding.query if finding.kind == "file" else defang(finding.query)
        lines.append(
            f"{finding.rating.upper()} {finding.score} {name} {clean(finding.comment, 60)}: {clean(finding.change)}"
        )
    text = "\n".join(lines)
    client.request("POST", url, json={"text": text, "content": text[:1900]})


def run(
    engine: Engine,
    targets: list[Target],
    show: Callable[[list[Finding]], None],
    *,
    every: int,
    once: bool,
    webhook: str,
) -> list[str]:
    """Check, report, sleep, repeat. Returns problems worth mentioning when run once."""
    engine.refresh = True
    while True:
        for source in [*engine.sources, *engine.host_sources]:
            source.resting = ""  # yesterday's quota is not today's
        findings = list(engine.sweep(targets))
        changed = [f for f in findings if f.change]
        show(findings)
        problems = []
        if changed and webhook:
            try:
                notify(engine.client, webhook, changed)
            except (SourceError, NotFound) as exc:
                problems.append(f"webhook failed: {exc or 'HTTP 404'}")
        if once:
            return problems
        if engine.client.stop.wait(every):
            return problems
