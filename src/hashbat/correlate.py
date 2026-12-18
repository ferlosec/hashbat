"""What the hashes in a batch have in common."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from .models import Finding


@dataclass
class Cluster:
    kind: str  # family | imphash | signer | c2 | delivery host ...
    value: str
    members: list[str]  # queried hashes


def clusters(findings: list[Finding]) -> list[Cluster]:
    """Group findings that share a telling trait. Only groups of two or more count."""
    groups: dict[tuple[str, str], list[str]] = defaultdict(list)
    for finding in findings:
        traits: set[tuple[str, str]] = set()
        if finding.families:
            traits.add(("family", finding.families[0].name))
        for key in ("imphash", "vhash", "tlsh", "registrar" if finding.rating == "malicious" else "", "prefix"):
            if finding.facts.get(key):
                traits.add((key, str(finding.facts[key])))
        # Two clean files from one vendor are no news. Signers matter once something looks wrong.
        if finding.facts.get("signer") and finding.rating in ("malicious", "suspicious"):
            traits.add(("signer", str(finding.facts["signer"])))
        traits |= {(n["kind"], n["value"]) for n in finding.network if n["kind"] in ("c2", "delivery", "resolves")}
        traits |= {("exploits", c["id"]) for c in finding.cves if finding.kind == "file"}
        traits |= {("actor", a) for a in finding.actors}
        traits |= {("same file", digest) for kind, digest in finding.hashes.items() if kind == "sha256"}
        for trait in traits:
            groups[trait].append(finding.query)
    found = [Cluster(kind, value, members) for (kind, value), members in groups.items() if len(members) > 1]
    return sorted(found, key=lambda c: (-len(c.members), c.kind, c.value))
