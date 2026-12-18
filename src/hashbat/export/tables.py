"""CSV, JSON, JSON Lines and Markdown."""

from __future__ import annotations

import csv
import json
from typing import Any, TextIO

from ..correlate import clusters
from ..models import ERROR, HIT, LOCAL, MISS, SKIPPED, Finding
from ..render import URL_LIMIT, basis, clean, defang

# Followed by one column for each source that was queried
COLUMNS = (
    "query",
    "kind",
    "rating",
    "score",
    "family",
    "detections",
    "known_by",
    "comment",
    "md5",
    "sha1",
    "sha256",
    "file_type",
    "size",
    "names",
    "urls",
    "signer",
    "imphash",
    "first_seen",
    "last_seen",
    "flags",
    "tags",
    "actors",
    "actor_basis",
    "techniques",
    "cves",
    "exploited_cves",
    "engines",
    "country",
    "as_name",
    "created",
    "compiled",
    "resolves",
    "change",
    "yara",
    "c2",
    "delivery",
    "summary",
)


def queried(findings: list[Finding]) -> list[str]:
    """Sources that were asked about at least one of these, leaving out those without a key."""
    return list(dict.fromkeys(e.source for f in findings for e in f.echoes if e.state != SKIPPED and e.source != LOCAL))


def record(finding: Finding) -> dict[str, Any]:
    """A finding as plain data, without the sources that were not queried."""
    data = finding.to_dict()
    data["echoes"] = [e for e in data["echoes"] if e["state"] != SKIPPED]
    return data


def _cell(value: object) -> str:
    """Flatten to one line, and stop spreadsheets from running remote text as a formula."""
    text = clean(value, 2000)
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def _row(f: Finding, sources: list[str]) -> list[str]:
    best = max(f.detections.values(), key=lambda d: d[1], default=None)
    values = {
        "query": f.query,
        "kind": f.kind,
        "rating": f.rating,
        "score": f.score,
        "comment": f.comment,
        "summary": f.summary,
        "family": f.families[0].name if f.families else "",
        "detections": f"{best[0]} of {best[1]}" if best else "",  # "4/70" would turn into a date in Excel
        "known_by": "; ".join(e.source for e in f.echoes if e.state == HIT),
        **{k: f.hashes.get(k, "") for k in ("md5", "sha1", "sha256")},
        **{k: f.facts.get(k, "") for k in ("file_type", "size", "signer", "imphash")},
        "first_seen": f.first_seen,
        "last_seen": f.last_seen,
        **{k: "; ".join(getattr(f, k)) for k in ("names", "flags", "tags", "techniques", "yara")},
        **{
            k: "; ".join(defang(n["value"]) for n in f.network if n["kind"] == k)
            for k in ("c2", "delivery", "resolves")
        },
        **{k: f.facts.get(k, "") for k in ("country", "as_name", "created", "compiled")},
        "cves": "; ".join(c["id"] for c in f.cves),
        "exploited_cves": "; ".join(c["id"] for c in f.cves if c["exploited"]),
        "engines": "; ".join(f"{vendor}: {name}" for vendor, name in f.engines.items()),
        "urls": "; ".join(map(defang, f.urls)),
        "actors": "; ".join(a["actor"] for a in f.attribution),
        "actor_basis": "; ".join(f"{a['actor']}: {a['basis']}" for a in f.attribution),
        "change": f.change,
    }
    said = {
        e.source: {HIT: e.headline or "known", MISS: "not seen", ERROR: f"no answer: {e.headline}"}.get(e.state, "")
        for e in f.echoes
    }
    return [_cell(values[c]) for c in COLUMNS] + [_cell(said.get(name, "")) for name in sources]


def write_rows(findings: list[Finding], out: TextIO, sources: list[str]) -> None:
    csv.writer(out).writerows(_row(f, sources) for f in findings)


def write_csv(findings: list[Finding], out: TextIO) -> None:
    sources = queried(findings)
    csv.writer(out).writerow([*COLUMNS, *sources])
    write_rows(findings, out, sources)


def write_json(findings: list[Finding], out: TextIO) -> None:
    shared = [{"trait": c.kind, "value": c.value, "hashes": c.members} for c in clusters(findings)]
    json.dump({"findings": [record(f) for f in findings], "shared": shared}, out, indent=2, ensure_ascii=False)
    out.write("\n")


def write_jsonl(findings: list[Finding], out: TextIO) -> None:
    for finding in findings:
        out.write(json.dumps(record(finding), ensure_ascii=False) + "\n")


def _md(value: object) -> str:
    text = clean(value)
    for char in "\\`*_[]<>|#":
        text = text.replace(char, "\\" + char)
    return text


def _name(f: Finding) -> str:
    return f.query if f.kind == "file" else clean(defang(f.query)).replace("`", "")


def _said(f: Finding, field: str, values: list[str]) -> str:
    return f"{', '.join(values)} {basis(f, field, values)}" if values else ""


def write_markdown(findings: list[Finding], out: TextIO) -> None:
    out.write("# hashbat report\n\n| Indicator | Rating | Score | Family | Known by |\n|---|---|---|---|---|\n")
    for f in findings:
        family = _md(f.families[0].name) if f.families else ""
        out.write(f"| `{_name(f)}` | {f.rating} | {f.score} | {family} | {sum(e.state == HIT for e in f.echoes)} |\n")
    for f in findings:
        out.write(f"\n## `{_name(f)}`\n\n")
        out.write(f"**{f.rating.capitalize()}, {f.score}/100.** {_md(f.summary)}\n\n")
        if f.comment:
            out.write(f"Comment: {_md(f.comment)}\n\n")
        for reason in f.reasons:
            points = f" ({reason.points:+d})" if reason.points else ""
            out.write(f"- {_md(reason.source)}{points}: {_md(reason.text)}\n")
        details = [
            ("File type", f.facts.get("file_type")),
            ("Names", _said(f, "names", f.names[:5])),
            (
                "Family",
                ", ".join(
                    f"{x.name} ({'conflicting, ' * x.conflicting}named by {', '.join(x.sources)})" for x in f.families
                ),
            ),
            *(("Threat actor, not observed", f"{a['actor']}, {a['basis']}") for a in f.attribution[:4]),
            ("ATT&CK", _said(f, "techniques", list(f.techniques))),
            *(
                ("CVE", f"{c['id']}{', exploited [CISA KEV]' if c['exploited'] else ''}, from {c['origin']}")
                for c in f.cves
            ),
            ("YARA", _said(f, "yara", f.yara[:10])),
            *(("Context", remark) for remark in f.context),
        ]
        rows = [f"- {label}: {_md(value)}\n" for label, value in details if value]
        rows += [
            f"- URL: `{clean(defang(u), URL_LIMIT).replace('`', '')}` {_md(basis(f, 'urls', [u]))}\n" for u in f.urls
        ]
        rows += [
            f"- {n['kind']}: `{clean(defang(n['value'])).replace('`', '')}`\n"
            for n in f.network
            if n["kind"] != "contacted"
        ]
        if rows:
            out.write("\n" + "".join(rows))
        if f.leads:
            out.write("\nNext steps:\n\n" + "".join(f"- {_md(lead)}\n" for lead in f.leads))
