"""Agreeing on a name.

Every vendor names malware its own way. This module maps the names in each
echo onto Malpedia's family list, lets the sources vote, and attaches what is
publicly known about the winner.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from .models import HIT, Echo, Family
from .net import Client, SourceError
from .sources.base import Dataset

# Words that fill AV labels without naming a family. Several are also real
# Malpedia aliases, which is exactly why they need to be ignored.
GENERIC = set(
    """
a adware agent android application archive artemis attribute autoit auto backdoor banker based behaveslike bot
bundler click coinminer confidence crypt crypted crypter cryptor deepscan detected downloader dropped dropper
encoder exploit file filerepmalware filecoder gen generic generickd genericrxaa genpack grayware hacktool heur
heuristic high html infostealer injector install java keylogger kryptik linux loader mal malicious malware
malgen maldoc miner moderate msil office packed packer password phishing possible potentially program proxy
python ransom ransomware rat riskware rootkit rogue score script shell shellcode spyware static stealer susgen
suspicious suspected thread tool trojan trojandownloader trojandropper trojanspy trojware tscope unknown
unsafe unwanted variant vbs virus w32 w64 wacatac win win32 win64 windows worm zusy razy ursu barys bulz lazy
jaik mint cerbu fragtor tedy strab eldorado
""".split()
)

_PLATFORMS = {"elf": ("elf",), "apk": ("apk", "android"), "osx": ("mach-o", "macos"), "js": ("javascript",)}


def squash(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


class FamilyBook:
    """Malpedia's public family list, indexed by every known alias."""

    def __init__(self, client: Client | None, data: dict[str, Any] | None = None) -> None:
        self._client = client
        self._data = data
        self._dataset = Dataset("malpedia", "https://malpedia.caad.fkie.fraunhofer.de/api/get/families")
        self._index: dict[str, list[str]] | None = None
        self._actors: set[str] | None = None
        self.problem = ""

    @staticmethod
    def _reduce(raw: dict[str, Any]) -> dict[str, Any]:
        return {
            key: {
                "name": f.get("common_name") or key,
                "aliases": f.get("alt_names") or [],
                "actors": f.get("attribution") or [],
                "about": (f.get("description") or "")[:600],
            }
            for key, f in raw.items()
        }

    def prepare(self) -> dict[str, list[str]]:
        if self._index is None:
            if self._data is None:
                try:
                    self._data = self._dataset.load(self._client, self._reduce) if self._client else {}
                except SourceError as exc:
                    self._data, self.problem = {}, str(exc)
            index: dict[str, list[str]] = defaultdict(list)
            for key, entry in self._data.items():
                for alias in {squash(a) for a in (entry["name"], key.split(".", 1)[-1], *entry["aliases"])}:
                    if len(alias) >= 4 and alias not in GENERIC:
                        index[alias].append(key)
            self._index = dict(index)
        return self._index

    def find(self, name: str, file_type: str = "") -> str | None:
        """Malpedia id for an exact name or alias, preferring the file's own platform."""
        keys = self.prepare().get(squash(name))
        if not keys:
            return None
        lowered = file_type.lower()
        wanted = next((p for p, hints in _PLATFORMS.items() if any(h in lowered for h in hints)), "win")

        def rank(key: str) -> tuple[bool, bool, str]:
            own_name = squash(self._data[key]["name"]) == squash(name) if self._data else False
            return (not key.startswith(wanted + "."), not own_name, key)

        return min(keys, key=rank)

    def mine(self, label: str, file_type: str = "") -> set[str]:
        """Families named anywhere inside an AV label such as 'Trojan:Win32/Emotet.DN'."""
        words = [w for w in re.split(r"[^A-Za-z0-9]+", label) if len(w) >= 4 and w.lower() not in GENERIC]
        return {key for word in words if (key := self.find(word, file_type))}

    def is_actor(self, name: str) -> bool:
        """Whether a name is a tracked threat group. Reporters type all sorts into that field."""
        self.prepare()
        if not self._data:
            return True  # no list to judge by, so pass it through
        if self._actors is None:
            self._actors = {squash(a) for entry in self._data.values() for a in entry["actors"]}
        return squash(name) in self._actors

    def describe(self, key: str) -> dict[str, Any]:
        return (self._data or {}).get(key, {})


def consensus(echoes: list[Echo], weights: dict[str, float], book: FamilyBook, file_type: str = "") -> list[Family]:
    """Weighted vote across sources, strongest family first."""
    votes: dict[str, dict[str, float]] = defaultdict(dict)  # family key -> source -> strength
    shown: dict[str, str] = {}

    def cast(key: str, source: str, strength: float) -> None:
        votes[key][source] = max(votes[key].get(source, 0), strength)

    for echo in echoes:
        if echo.state != HIT:
            continue
        weight = weights.get(echo.source, 0.5)
        for name, strength in echo.families.items():
            if key := book.find(name, file_type):
                cast(key, echo.source, weight * strength)
            elif squash(name) and squash(name) not in GENERIC:
                shown.setdefault(squash(name), name)
                cast(squash(name), echo.source, weight * strength * 0.6)  # unrecognised name, weaker vote
        # One source may carry dozens of AV labels. Its vote is split by how often each family shows up.
        mined: dict[str, int] = defaultdict(int)
        for label in echo.labels:
            for key in book.mine(label, file_type):
                mined[key] += 1
        top = max(mined.values(), default=0)
        for key, count in mined.items():
            cast(key, echo.source, weight * 0.8 * count / top)

    families = []
    for key, by_source in votes.items():
        info = book.describe(key)
        families.append(
            Family(
                name=info.get("name") or shown.get(key, key),
                votes=round(sum(by_source.values()), 2),
                sources=sorted(by_source, key=lambda s: -by_source[s]),
                aliases=info.get("aliases", []),
                description=info.get("about", ""),
                actors=info.get("actors", []),
                link=f"https://malpedia.caad.fkie.fraunhofer.de/details/{key}" if info else "",
            )
        )
    families.sort(key=lambda f: (-f.votes, f.name))
    # A stray mention should not sit beside a family that most sources agree on.
    return [f for f in families if f.votes >= families[0].votes * 0.4][:4]
