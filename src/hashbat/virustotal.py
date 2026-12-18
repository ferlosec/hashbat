"""VirusTotal features beyond lookups: quota, comments, rescans and retrohunts."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from .engine import Engine
from .models import Echo
from .net import NotFound, SourceError
from .sources.antivirus import VENDORS, VT, VirusTotal, digest_file

# Comments, strings and regexes can all contain text that looks like a rule.
_YARA_NOISE = re.compile(
    r'"(?:\\.|[^"\\\n])*"|/\*.*?\*/|//[^\n]*|(?<==)\s*/(?:\\.|[^/\\\n])+/[is]*|\{[0-9A-Fa-f?\s\[\]()|~-]+\}', re.S
)
_YARA_RULE = re.compile(r"\b((?:(?:private|global)\s+)*)rule\s+([A-Za-z_]\w*)")


def client(engine: Engine) -> VirusTotal:
    source = next((s for s in engine.sources if type(s) is VirusTotal), None)
    if source is None or not source.key:
        raise ValueError("this needs a VirusTotal key. Add one with 'hashbat keys set virustotal'")
    return source


def quota(vt: VirusTotal) -> list[tuple[str, int, int]]:
    """(name, used, allowed) for each request allowance of the key's owner."""
    data = vt.ask(f"users/{vt.key}")["attributes"].get("quotas") or {}
    out = []
    for name in ("api_requests_hourly", "api_requests_daily", "api_requests_monthly"):
        row = data.get(name) or {}
        if row:
            out.append((name.removeprefix("api_requests_"), int(row.get("used", 0)), int(row.get("allowed", 0))))
    return out


def comment(vt: VirusTotal, value: str, text: str) -> None:
    """Publish a comment. Everyone on VirusTotal can read it."""
    body = {"data": {"type": "comment", "attributes": {"text": text}}}
    vt.post(f"{VT}/files/{value}/comments", headers={"x-apikey": vt.key}, json=body)


def rescan(vt: VirusTotal, value: str) -> None:
    """Ask for a fresh scan of a file VirusTotal already holds."""
    vt.post(f"{VT}/files/{value}/analyse", headers={"x-apikey": vt.key})


def rule_names(source: str) -> list[str]:
    """Names of the non-private rules in a YARA ruleset."""
    cleaned = _YARA_NOISE.sub(" ", source)
    return [m[2] for m in _YARA_RULE.finditer(cleaned) if "private" not in m[1]]


def retrohunt(vt: VirusTotal, job: str) -> Iterator[tuple[str, str, Echo]]:
    """(sha256, rule name, echo) for every match of a retrohunt job."""
    if not re.fullmatch(r"[\w-]+", job):
        raise ValueError("that does not look like a retrohunt id, such as user-1234567890")
    headers = {"x-apikey": vt.key}
    url: str | None = f"{VT}/intelligence/retrohunt_jobs/{job}/matching_files?limit=300"
    vendors = tuple(vt.config.vendors) or VENDORS
    while url:
        page = vt.call("GET", url, paced=False, headers=headers)  # unpaced: this needs a premium key anyway
        for row in page.get("data") or []:
            if "error" in row or "attributes" not in row:
                continue
            rule = (row.get("context_attributes") or {}).get("rule_name", "")
            yield row["id"], rule, vt.echo(**digest_file(row["attributes"], row["id"], vendors))
        url = (page.get("links") or {}).get("next")
        if url and not url.startswith(f"{VT}/"):
            raise SourceError("the next page is on an unexpected host")


def silent_rules(vt: VirusTotal, job: str, matched: set[str]) -> tuple[list[str], bool]:
    """Rules of a retrohunt that matched nothing, and whether the job has finished."""
    try:
        a: dict[str, Any] = vt.ask(f"intelligence/retrohunt_jobs/{job}")["attributes"]
    except NotFound:
        raise SourceError("no such retrohunt") from None
    return sorted(set(rule_names(a.get("rules") or "")) - matched), a.get("status") == "finished"
