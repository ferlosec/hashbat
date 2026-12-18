"""Going from an idea to indicators: search by family, technique, actor, rule, imphash and more."""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any

from .dates import day
from .engine import Engine
from .net import NotFound, SourceError
from .sources.abusech import AbuseCh, MalwareBazaar, ThreatFox
from .sources.antivirus import VirusTotal
from .sources.base import Source
from .sources.community import Otx, Valhalla
from .targets import Target, classify

MAX_RULES = 25  # Valhalla bans bulk rule lookups
MAX_PULSES = 8
BAZAAR_FIELDS = {
    "tag": ("get_taginfo", "tag"), "family": ("get_siginfo", "signature"), "imphash": ("get_imphash", "imphash"),
    "tlsh": ("get_tlsh", "tlsh"), "yara": ("get_yarainfo", "yara_rule"), "clamav": ("get_clamavinfo", "clamav"),
    "icon": ("get_dhash_icon", "dhash_icon"), "cert": ("get_certificate", "serial_number"),
}  # fmt: skip
FIELDS = (*BAZAAR_FIELDS, "rule", "actor", "technique", "vt", "any")
HELP = (
    "a word, an ATT&CK id (T1059, S0154, G0049), or field:value with one of "
    "family, tag, imphash, tlsh, yara, clamav, icon, cert, rule, actor, technique, vt"
)


@dataclass
class Catch:
    value: str
    note: str
    source: str
    seen: str = ""  # YYYY-MM-DD, if the source says
    positives: int | None = None  # AV detections, if the source says


def parse(query: str) -> tuple[str, str]:
    """Split 'field:value', guessing the field for a bare word."""
    field, mark, value = query.partition(":")
    if mark and field.lower() in FIELDS:
        return field.lower(), value.strip()
    if re.fullmatch(r"[TSG]\d{4}(\.\d{3})?", query, re.I):
        return "technique", query.upper()
    return "any", query.strip()


def _valhalla(source: Source, field: str, value: str) -> Iterator[Catch]:
    def ask(path: str, **data: str) -> dict[str, Any]:
        url = f"https://valhalla.nextron-systems.com/api/v1/{path}"
        return source.post(url, data={"apikey": source.key, **data})

    if field == "rule":  # walk the rules themselves, which gets past the match limit of a keyword search
        for rule in (ask("keyword", keyword=value).get("results") or [])[:MAX_RULES]:
            time.sleep(0.2)
            for row in ask("ruleinfo", rulename=rule["name"]).get("rule_matches") or []:
                yield _valhalla_row(row, rule["name"])
        return
    for row in ask("keyword-matches", keyword=value).get("results") or []:
        yield _valhalla_row(row, row.get("rulename", ""))


def _valhalla_row(row: dict[str, Any], rule: str) -> Catch:
    try:
        seen = parsedate_to_datetime(row.get("timestamp", "")).strftime("%Y-%m-%d")
    except (TypeError, ValueError):
        seen = day(row.get("timestamp"))
    return Catch(row["hash"], rule, "valhalla", seen, row.get("positives"))


def _bazaar(source: Source, field: str, value: str) -> Iterator[Catch]:
    assert isinstance(source, AbuseCh)
    for name in ("family", "tag") if field == "any" else (field,):
        query, parameter = BAZAAR_FIELDS[name]
        form = {"query": query, parameter: value}
        if name != "cert":
            form["limit"] = "250"
        try:
            rows = source.ask("https://mb-api.abuse.ch/api/v1/", data=form)["data"]
        except NotFound:
            continue
        for row in rows:
            note = " ".join(filter(None, [row.get("signature"), row.get("file_name")]))
            yield Catch(row["sha256_hash"], note, "malwarebazaar", day(row.get("first_seen")))


def _threatfox(source: Source, field: str, value: str) -> Iterator[Catch]:
    assert isinstance(source, AbuseCh)
    key = "tag" if field == "tag" else "malware"
    query = {"query": "taginfo" if field == "tag" else "malwareinfo", key: value, "limit": 250}
    for row in source.ask("https://threatfox-api.abuse.ch/api/v1/", json=query)["data"]:
        ioc = str(row.get("ioc", ""))
        if not classify(ioc) and ":" in ioc:
            ioc = ioc.rsplit(":", 1)[0].strip("[]")
        note = f"{row.get('malware_printable', '')} {row.get('threat_type', '')}".strip()
        yield Catch(ioc, note, "threatfox", day(row.get("first_seen")))


def _otx(source: Source, field: str, value: str) -> Iterator[Catch]:
    auth, base = {"X-OTX-API-KEY": source.key}, "https://otx.alienvault.com/api/v1"
    query = {"actor": f'adversary:"{value}"', "tag": f"tag:{value}"}.get(field, value)
    pulses = source.get(
        f"{base}/search/pulses", params={"q": query, "limit": MAX_PULSES, "sort": "-modified"}, headers=auth
    )
    for pulse in (pulses.get("results") or [])[:MAX_PULSES]:
        rows = source.get(f"{base}/pulses/{pulse['id']}/indicators", params={"limit": 200}, headers=auth)
        for row in rows.get("results") or []:
            yield Catch(str(row.get("indicator", "")), pulse.get("name", "")[:100], "otx", day(row.get("created")))


def _virustotal(source: Source, field: str, value: str) -> Iterator[Catch]:
    assert isinstance(source, VirusTotal)
    for row in source.ask("intelligence/search", query=value, limit=300) or []:
        a = row.get("attributes") or {}
        bad = (a.get("last_analysis_stats") or {}).get("malicious")
        yield Catch(row["id"], a.get("meaningful_name", ""), "virustotal", day(a.get("first_submission_date")), bad)


Provider = Callable[[Source, str, str], Iterator[Catch]]
PROVIDERS: tuple[tuple[type[Source], Provider, frozenset[str]], ...] = (
    (Valhalla, _valhalla, frozenset({"any", "rule", "family", "tag", "actor", "technique", "yara"})),
    (MalwareBazaar, _bazaar, frozenset({"any", *BAZAAR_FIELDS})),
    (ThreatFox, _threatfox, frozenset({"any", "family", "tag"})),
    (Otx, _otx, frozenset({"any", "family", "tag", "actor", "technique"})),
    (VirusTotal, _virustotal, frozenset({"vt"})),
)


def hunt(
    engine: Engine, query: str, *, max_age: int = 0, min_detections: int = 0, limit: int = 100
) -> tuple[list[Target], dict[str, str]]:
    """Search every ready provider. Returns the targets and what each provider had to say."""
    field, value = parse(query)
    if not value:
        raise ValueError(f"hunt for {HELP}")
    oldest = (datetime.now(UTC) - timedelta(days=max_age)).strftime("%Y-%m-%d") if max_age else ""
    found: dict[str, Target] = {}
    notes: dict[str, str] = {}
    for cls, search, fields in PROVIDERS:
        source = next((s for s in engine.sources if type(s) is cls), None)
        if source is None or field not in fields:
            continue
        if not source.key or source.trouble:
            notes[cls.name] = source.trouble or f"needs key, see 'hashbat keys set {cls.key_name}'"
            continue
        count = 0
        try:
            for catch in search(source, field, value):
                if oldest and catch.seen and catch.seen < oldest:
                    continue
                if catch.positives is not None and catch.positives < min_detections:
                    continue
                target = Target(
                    catch.value.lower() if "/" not in catch.value else catch.value, f"{catch.source}: {catch.note}"
                )
                if target.kind == "unknown" or target.hollow:
                    continue
                count += 1
                if len(found) < limit:
                    found.setdefault(target.value, target)
            notes[cls.name] = f"{count} found"
        except NotFound:
            notes[cls.name] = "nothing found"
        except SourceError as exc:
            notes[cls.name] = str(exc)
        except (KeyError, TypeError, AttributeError, ValueError) as exc:
            notes[cls.name] = f"could not read the reply ({type(exc).__name__})"
    if not notes:
        raise ValueError(f"no source can search by {field}")
    return list(found.values()), notes
