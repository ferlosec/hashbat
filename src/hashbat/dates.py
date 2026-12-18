"""One date format everywhere: YYYY-MM-DD."""

from __future__ import annotations

import datetime as dt
import re
from typing import Any

_MONTHS = {m: n for n, m in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split(), 1)}
_MONTH = r"(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?"
_YEAR = r"((?:19|20)\d{2})"
_EDGE = r"(?<![\w./-])"
_END = r"(?![\w/-]|\.\d)"
_NUMERIC = re.compile(rf"{_EDGE}(\d{{1,2}})([-/.])(\d{{1,2}})\2{_YEAR}{_END}")
_YEAR_FIRST = re.compile(rf"{_EDGE}{_YEAR}([-/.])(\d{{1,2}})\2(\d{{1,2}}){_END}")
_DAY_MONTH = re.compile(rf"{_EDGE}(\d{{1,2}})(?:st|nd|rd|th)?[ -]{_MONTH}[ -],? ?{_YEAR}{_END}", re.I)
_MONTH_DAY = re.compile(rf"{_EDGE}{_MONTH} (\d{{1,2}})(?:st|nd|rd|th)?,? {_YEAR}{_END}", re.I)


def _date(year: str, month: int, day: str | int) -> dt.date | None:
    try:
        return dt.date(int(year), month, int(day))
    except ValueError:
        return None


def iso_dates(text: str, near: str = "") -> str:
    """Rewrite each date in a text as YYYY-MM-DD.

    03-09-2025 can be March or September. `near`, an ISO date known to be close,
    such as the day a report was published, settles it. Without that help an
    ambiguous date stays exactly as it was written.
    """

    def numeric(match: re.Match[str]) -> str:
        first, _, second, year = match.groups()
        options = {d for d in (_date(year, int(second), first), _date(year, int(first), second)) if d}
        if len(options) > 1 and near:
            anchor = dt.date.fromisoformat(near)
            options = {min(options, key=lambda d: abs(d - anchor))}
        return options.pop().isoformat() if len(options) == 1 else match.group()

    def plain(match: re.Match[str], year: str, month: int, day: str) -> str:
        found = _date(year, month, day)
        return found.isoformat() if found else match.group()

    text = _NUMERIC.sub(numeric, text)
    text = _YEAR_FIRST.sub(lambda m: plain(m, m[1], int(m[3]), m[4]), text)
    text = _DAY_MONTH.sub(lambda m: plain(m, m[3], _MONTHS[m[2][:3].lower()], m[1]), text)
    return _MONTH_DAY.sub(lambda m: plain(m, m[3], _MONTHS[m[1][:3].lower()], m[2]), text)


def day(value: Any) -> str:
    """The day in an epoch number or date string as YYYY-MM-DD, or '' if it cannot be told."""
    if not value:
        return ""
    if isinstance(value, (int, float)):
        return dt.datetime.fromtimestamp(value, dt.UTC).strftime("%Y-%m-%d")
    match = re.search(r"(?<!\d)\d{4}-\d{2}-\d{2}(?!\d)", iso_dates(str(value)))
    return match.group() if match else ""


def seen(value: Any) -> str:
    """Like `day`, but a date we cannot read is kept as the source wrote it."""
    raw = str(value or "").strip()
    return day(value) or (raw[:40] if re.search(r"\d", raw) else "")


def age(iso: str, today: dt.date | None = None) -> str:
    """How long ago a day was, such as '8 years ago'. Empty for anything that is not a past ISO date."""
    if not is_iso(iso):
        return ""
    now, then = today or dt.datetime.now(dt.UTC).date(), dt.date.fromisoformat(iso)
    days = (now - then).days
    months = (now.year - then.year) * 12 + now.month - then.month - (now.day < then.day)
    if days <= 0:
        return "today" if days == 0 else ""
    number, unit = (months // 12, "year") if months >= 12 else (months, "month") if months else (days, "day")
    return f"{number} {unit}{'s' * (number != 1)} ago"


def is_iso(text: str) -> bool:
    return re.fullmatch(r"\d{4}-\d{2}-\d{2}", text) is not None
