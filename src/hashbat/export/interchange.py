"""Formats other platforms import: STIX 2.1, MISP events and ATT&CK Navigator layers."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any, TextIO

from ..models import Finding
from ..targets import classify
from .rules import NAMESPACE, bad_hosts, today

STIX_HASH = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}


def _id(kind: str, *seed: object) -> str:
    return f"{kind}--{uuid.uuid5(NAMESPACE, '|'.join(map(str, (kind, *seed))))}"


def write_stix(findings: list[Finding], out: TextIO) -> None:
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    base = {"spec_version": "2.1", "created": now, "modified": now}
    author = {
        "type": "identity",
        "id": _id("identity", "hashbat"),
        **base,
        "name": "hashbat",
        "identity_class": "system",
    }
    objects: dict[str, dict[str, Any]] = {author["id"]: author}

    def add(item: dict[str, Any]) -> str:
        objects.setdefault(item["id"], {**base, "created_by_ref": author["id"], **item})
        return item["id"]

    def relate(source: str, how: str, target: str) -> None:
        add({"type": "relationship", "id": _id("relationship", source, how, target), "relationship_type": how,
             "source_ref": source, "target_ref": target})  # fmt: skip

    def indicate(name: str, pattern: str, score: int, about: str) -> str:
        return add({"type": "indicator", "id": _id("indicator", pattern), "name": name, "description": about,
                    "pattern": pattern, "pattern_type": "stix", "valid_from": now, "confidence": score,
                    "indicator_types": ["malicious-activity"]})  # fmt: skip

    for f in findings:
        if f.rating not in ("malicious", "suspicious") or "abusable" in f.flags:
            continue
        malware = None
        if f.families:
            top = f.families[0]
            malware = add({"type": "malware", "id": _id("malware", top.name.lower()), "name": top.name, "is_family": True,
                           **({"aliases": top.aliases} if top.aliases else {})})  # fmt: skip
            for technique, name in f.techniques.items():
                reference = {"source_name": "mitre-attack", "external_id": technique,
                             "url": f"https://attack.mitre.org/techniques/{technique.replace('.', '/')}/"}  # fmt: skip
                pattern = add({"type": "attack-pattern", "id": _id("attack-pattern", technique), "name": name or technique,
                               "external_references": [reference]})  # fmt: skip
                relate(malware, "uses", pattern)
        if f.kind == "file":
            tests = " OR ".join(f"file:hashes.'{STIX_HASH[k]}' = '{v}'" for k, v in f.hashes.items())
            indicator = indicate(f.names[0] if f.names else f.query, f"[{tests}]", f.score, f.summary)
            if malware:
                relate(indicator, "indicates", malware)
    paths = {"domain": "domain-name:value", "url": "url:value"}
    for value, why in bad_hosts(findings).items():
        kind = classify(value) or "url"
        path = paths.get(kind) or ("ipv6-addr:value" if ":" in value else "ipv4-addr:value")
        indicate(value, f"[{path} = '{value}']", 75, why)
    json.dump({"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": list(objects.values())}, out, indent=2)
    out.write("\n")


def write_misp(findings: list[Finding], out: TextIO) -> None:
    """One unpublished event, visible to your organisation only until you decide otherwise."""
    attributes: list[dict[str, Any]] = []
    tags = {"tlp:amber"}
    for f in findings:
        actionable = f.rating == "malicious"
        note = f"{f.rating} {f.score}/100. {f.comment}".strip()
        if f.kind == "file":
            for kind, value in f.hashes.items():
                attributes.append({"type": kind, "category": "Payload delivery", "value": value, "to_ids": actionable,
                                   "comment": note})  # fmt: skip
        else:
            kind = {"ip": "ip-dst"}.get(f.kind, f.kind)
            attributes.append({"type": kind, "category": "Network activity", "value": f.query, "to_ids": actionable,
                               "comment": note})  # fmt: skip
        if actionable:
            for cve in f.cves:
                attributes.append({"type": "vulnerability", "category": "External analysis", "value": cve["id"],
                                   "to_ids": False, "comment": cve["name"]})  # fmt: skip
            tags |= {f'misp-galaxy:malpedia="{f.families[0].name}"'} if f.families else set()
    present = {a["value"] for a in attributes}
    for value, why in bad_hosts(findings).items():
        if value not in present:
            kind = {"ip": "ip-dst"}.get(classify(value) or "url", classify(value) or "url")
            attributes.append(
                {"type": kind, "category": "Network activity", "value": value, "to_ids": True, "comment": why}
            )
    unique = {(a["type"], a["value"]): a for a in attributes}
    event = {
        "info": f"hashbat: {len(findings)} indicators", "date": today(), "analysis": "1", "published": False,
        "threat_level_id": "1" if any(f.rating == "malicious" for f in findings) else "3", "distribution": "0",
        "Attribute": list(unique.values()), "Tag": [{"name": t} for t in sorted(tags)],
    }  # fmt: skip
    json.dump({"Event": event}, out, indent=2, ensure_ascii=False)
    out.write("\n")


def write_navigator(findings: list[Finding], out: TextIO) -> None:
    """An ATT&CK Navigator layer. The score is how many bad files use the technique."""
    users: dict[str, list[str]] = {}
    for f in findings:
        if f.rating in ("malicious", "suspicious"):
            for technique in f.techniques:
                users.setdefault(technique, []).append(f.families[0].name if f.families else f.query[:12])
    top = max((len(u) for u in users.values()), default=1)
    layer = {
        "name": f"hashbat {today()}", "domain": "enterprise-attack", "versions": {"layer": "4.5", "navigator": "5.0.0"},
        "description": f"Techniques reported for {len(findings)} indicators", "hideDisabled": False,
        "gradient": {"colors": ["#fff3d6", "#f5b83d", "#c22f3d"], "minValue": 0, "maxValue": top},
        "techniques": [
            {"techniqueID": t, "score": len(u), "comment": ", ".join(dict.fromkeys(u)), "enabled": True,
             "showSubtechniques": "." in t}
            for t, u in sorted(users.items())
        ],
    }  # fmt: skip
    json.dump(layer, out, indent=2)
    out.write("\n")
