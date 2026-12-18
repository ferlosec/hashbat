"""Pulses describe campaigns and lists of indicators, not the file itself.

One pulse can name a dozen families and techniques for thousands of unrelated
hashes. So pulses are kept apart from what sources say about the file, and only
those that are small and agree with the rest of the evidence are used at all.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from .models import HIT, Echo, Family
from .sources.base import uniq

if TYPE_CHECKING:
    from .families import FamilyBook

BULK = 500  # a pulse with more indicators than this is a dump


def is_bulk(pulse: dict[str, Any]) -> bool:
    return int(pulse.get("indicators") or 0) > BULK


def sift(
    echoes: list[Echo], families: list[Family], book: FamilyBook, file_type: str = ""
) -> tuple[list[Echo], dict[str, str]]:
    """Add what the usable pulses say to each echo. Also returns the ignored pulses, as link -> reason."""
    lead = families[0].name if families else ""
    ignored: dict[str, str] = {}
    out = []
    for echo in echoes:
        if echo.state != HIT or not echo.pulses:
            out.append(echo)
            continue
        kept = []
        for pulse in echo.pulses:
            named = book.told(pulse, file_type)
            if is_bulk(pulse):
                ignored[pulse["link"]] = f"bulk list of {pulse['indicators']} indicators"
            elif lead and named and lead not in named:
                ignored[pulse["link"]] = f"is about {', '.join(sorted(named)[:3])}, not {lead}"
            else:
                kept.append(pulse)
        out.append(_unfold(echo, kept, book))
    return out, ignored


def _unfold(echo: Echo, pulses: list[dict[str, Any]], book: FamilyBook) -> Echo:
    counts = Counter(technique for pulse in pulses for technique in pulse["techniques"])
    titles = {k: v for pulse in pulses for k, v in pulse["techniques"].items()}
    floor = 1 if len(pulses) <= 3 else 2  # among many pulses, one that tags everything should not win
    newest = sorted(pulses, key=lambda p: p["date"], reverse=True)
    return replace(
        echo,
        labels=[*echo.labels, *uniq(f for p in pulses for f in p["families"] if book.is_label(f))],
        techniques={**echo.techniques, **{t: titles[t] for t, c in counts.most_common(15) if c >= floor}},
        actors=[*echo.actors, *uniq(p["adversary"] for p in pulses)],
        cves=uniq([*echo.cves, *(c for p in pulses for c in p["cves"])]),
        reports=[*echo.reports, *({k: p[k] for k in ("title", "link", "date")} for p in newest[:8])],
    )
