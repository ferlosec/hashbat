"""Writing findings to disk. The file name decides the format."""

from __future__ import annotations

import csv
import json
from collections.abc import Callable
from pathlib import Path
from typing import TextIO

from ..models import Finding
from . import interchange, page, rules, tables

Writer = Callable[[list[Finding], TextIO], None]

# Suffix -> (writer, what it is). Longer suffixes are tried first.
FORMATS: dict[str, tuple[Writer, str]] = {
    ".csv": (tables.write_csv, "spreadsheet"),
    ".json": (tables.write_json, "everything, with links between indicators"),
    ".jsonl": (tables.write_jsonl, "one JSON object per line"),
    ".md": (tables.write_markdown, "Markdown report"),
    ".html": (page.write_html, "self-contained HTML report"),
    ".stix.json": (interchange.write_stix, "STIX 2.1 bundle"),
    ".misp.json": (interchange.write_misp, "MISP event"),
    ".layer.json": (interchange.write_navigator, "ATT&CK Navigator layer"),
    ".yar": (rules.write_yara, "YARA rules"),
    ".sigma.yml": (rules.write_sigma, "Sigma rules"),
    ".kql": (rules.write_kql, "Defender and Sentinel hunting queries"),
    ".spl": (rules.write_splunk, "Splunk searches"),
    ".rules": (rules.write_suricata, "Suricata rules"),
    ".txt": (rules.write_blocklist, "blocklist, one indicator per line"),
}


def format_of(path: Path) -> str | None:
    name = path.name.lower()
    return next((s for s in sorted(FORMATS, key=len, reverse=True) if name.endswith(s)), None)


def already_in(path: Path) -> set[str]:
    """Indicators an earlier run wrote to this CSV or JSON Lines file."""
    if not path.exists():
        return set()
    with path.open(encoding="utf-8", newline="") as handle:
        if format_of(path) == ".csv":
            reader = csv.reader(handle)
            header = next(reader, None)
            if header is None:
                return set()
            if tuple(header) != tables.COLUMNS:
                raise ValueError(
                    f"{path} has different columns, so rows would not line up. Write to a new file instead"
                )
            return {row[0] for row in reader if row}
        if format_of(path) == ".jsonl":
            return {json.loads(line)["query"] for line in handle if line.strip()}
    raise ValueError("--append works with .csv and .jsonl files")


def write(findings: list[Finding], path: Path, *, append: bool = False) -> None:
    suffix = format_of(path)
    assert suffix is not None
    if append and path.exists() and path.stat().st_size:
        with path.open("a", encoding="utf-8", newline="") as handle:
            if suffix == ".csv":
                tables.write_rows(findings, handle)
            else:
                tables.write_jsonl(findings, handle)
        return
    with path.open("w", encoding="utf-8", newline="") as handle:
        FORMATS[suffix][0](findings, handle)
