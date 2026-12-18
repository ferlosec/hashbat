"""Agreeing on a name.

Every vendor names malware its own way. This module maps the names in each
echo onto Malpedia's family list, lets the sources vote, and attaches what is
publicly known about the winner.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from typing import Any

from .campaigns import is_bulk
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
ddos macos unix jaik mint cerbu fragtor tedy strab eldorado
""".split()
)

# A small curated map on top of Malpedia. Malpedia lists tools and frameworks as families, and pulses name
# techniques and campaigns in the same field as malware, so neither can say on its own what a name is.
KINDS = ("family", "tool", "technique", "unknown")
# Part of a bigger toolkit: shown as "Metasploit (Meterpreter)" and counted as one name.
PARENTS = {
    "meterpreter": "Metasploit", "metasploitframework": "Metasploit", "msfvenom": "Metasploit",
    "cobaltstrikebeacon": "Cobalt Strike", "cobaltstrikestager": "Cobalt Strike", "cobeacon": "Cobalt Strike",
    "xmrigminer": "XMRig", "xmrigcoinminer": "XMRig", "winring0x64sys": "WinRing0", "winring0sys": "WinRing0",
    "winring0x64": "WinRing0", "powershellempire": "Empire", "bruteratelc4": "Brute Ratel",
    "sliverimplant": "Sliver", "havocdemon": "Havoc",
}  # fmt: skip
# Legitimate or dual-use software, offensive frameworks and miners: real software, but not malware families.
TOOLS = {
    "Metasploit", "Cobalt Strike", "Mimikatz", "XMRig", "Sliver", "Brute Ratel", "Havoc", "Mythic", "Empire",
    "Covenant", "Impacket", "PsExec", "Rubeus", "SharpHound", "BloodHound", "LaZagne", "AdFind", "Rclone",
    "ngrok", "Chisel", "frp", "Plink", "Nmap", "Masscan", "Advanced IP Scanner", "AnyDesk", "TeamViewer",
    "ScreenConnect", "Atera", "NetSupport Manager", "SweetPotato", "GodPotato", "JuicyPotato", "PrintSpoofer",
    "WinRing0", "NanoMiner", "PhoenixMiner", "lolMiner", "Process Hacker", "GMER", "PC Hunter", "Ligolo",
    "Nanodump", "ProcDump", "Responder", "CrackMapExec", "NetExec", "Ghostpack", "SharpUp", "Seatbelt",
}  # fmt: skip
# Ways of working and named operations. They belong next to the family, never in its place.
TECHNIQUES = {
    "EtherHiding", "ClickFix", "FakeCaptcha", "Malvertising", "SEO Poisoning", "DLL Sideloading",
    "DLL Hijacking", "Living off the Land", "LOLBins", "BYOVD", "Typosquatting", "Supply Chain",
    "Watering Hole", "Drive-by Download", "Fileless", "Process Hollowing", "Process Injection",
    "HTML Smuggling", "Quishing", "Cryptojacking", "Brute Force", "Credential Stuffing", "Password Spraying",
    "Pass the Hash", "Kerberoasting", "Golden Ticket", "Web Shell", "ClearFake", "SocGholish Injection",
}  # fmt: skip
_SHOWN = {re.sub(r"[^a-z0-9]", "", n.lower()): n for n in (*TOOLS, *TECHNIQUES)}
_TOOL_KEYS = {re.sub(r"[^a-z0-9]", "", n.lower()) for n in TOOLS}
_TECHNIQUE_KEYS = {re.sub(r"[^a-z0-9]", "", n.lower()) for n in TECHNIQUES}

FROM_LABEL = 0.8  # an AV label is a step removed from a family name
FROM_PULSE = 0.25  # a pulse is about a campaign, not about the file
# What nearly every AV vendor says, where the family list leads with another name.
PREFERRED = {"elf.bashlite": "Gafgyt"}

_LABEL = re.compile(r"[:/\\!\[]|\..*\.")
# Type:Platform/Family.Variant and Platform.Type.Family-Number
_STRUCTURED = re.compile(r"[\w-]+:\w+/([A-Za-z]{4,})|\w+\.\w+\.([A-Za-z]{4,})(?:-[\d-]+)?")
_PLATFORMS = {"elf": ("elf",), "apk": ("apk", "android"), "osx": ("mach-o", "macos"), "js": ("javascript",)}


def squash(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def canonical(name: str) -> tuple[str, str]:
    """The name to show for a family, and the part it names when it is one, as ('Metasploit', 'Meterpreter')."""
    key = squash(name)
    if parent := PARENTS.get(key):
        return parent, _SHOWN.get(key, name)
    return _SHOWN.get(key, name), ""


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

    def title(self, key: str) -> str:
        return PREFERRED.get(key) or self.describe(key).get("name") or key

    @staticmethod
    def is_label(name: str) -> bool:
        """Whether a name is a raw AV label such as 'DDoS:Linux/Gafgyt.YA!MTB' and not a family."""
        return bool(_LABEL.search(name)) or ("." in name and name.split(".")[0].lower() in GENERIC)

    def mined(self, label: str, file_type: str = "") -> set[str]:
        """Names of the families in an AV label."""
        found = {self.title(key) for key in self.mine(label, file_type)}
        # With no list to look names up in, trust the two naming schemes that say where the family stands.
        if not found and not self._data and (match := _STRUCTURED.match(label)):
            name = match[1] or match[2]
            return set() if name.lower() in GENERIC else {name}
        return found

    def names(self, text: str, file_type: str = "") -> dict[str, float]:
        """The families a source means by a name or label, and how sure that reading is."""
        if self.is_label(text):
            return dict.fromkeys(self.mined(text, file_type), FROM_LABEL)
        if key := self.find(text, file_type):
            return {self.title(key): 1.0}
        return {text: 0.6} if squash(text) and squash(text) not in GENERIC else {}

    def told(self, pulse: dict[str, Any], file_type: str = "") -> dict[str, float]:
        """Every family a pulse names."""
        return {name: certainty for name, (certainty, _) in self.read(pulse["families"], file_type).items()}

    def read(self, texts: list[str], file_type: str = "") -> dict[str, tuple[float, list[str]]]:
        """Every family some names or labels mean, merged into its toolkit, with the names that led there."""
        out: dict[str, tuple[float, list[str]]] = {}
        for text in texts:
            for name, certainty in self.names(text, file_type).items():
                shown, _ = canonical(name)
                held, said = out.get(shown, (0.0, []))
                out[shown] = (max(certainty, held), [*said, name] if name not in said else said)
        return out

    def kind(self, name: str) -> str:
        """Whether a name is a malware family, a tool, a technique or campaign, or nothing anyone can place."""
        key = squash(canonical(name)[0])
        if key in _TECHNIQUE_KEYS:
            return "technique"
        if key in _TOOL_KEYS:
            return "tool"
        return "family" if self.find(name) else "unknown"

    def about(self, *names: str) -> tuple[str, dict[str, Any]]:
        """Malpedia's id and entry for the first of these names it knows."""
        for name in names:
            if key := self.find(name):
                return key, self.describe(key)
        return "", {}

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


class Ballot:
    """Votes for family names, by source. Spellings of one name count as one."""

    def __init__(self) -> None:
        self.votes: dict[str, dict[str, float]] = defaultdict(dict)
        self.shown: dict[str, str] = {}
        self.members: dict[str, list[str]] = defaultdict(list)
        self.mentions: dict[str, Counter[str]] = defaultdict(Counter)
        self.direct: dict[str, set[str]] = defaultdict(set)  # sources that said it about the file, not a pulse
        self.rank: dict[str, int] = {}  # lower ranks first when the votes tie, such as families before techniques

    def cast(
        self, name: str, source: str, strength: float, *, said: Iterable[str] = (), times: int = 1, direct: bool = True
    ) -> None:
        shown, part = canonical(name)
        key = squash(shown)
        self.shown.setdefault(key, shown)
        self.votes[key][source] = max(self.votes[key].get(source, 0), strength)
        self.mentions[key][source] += times
        if direct:
            self.direct[key].add(source)
        for member in [part, *(canonical(n)[1] for n in said)]:
            if member and member not in self.members[key]:
                self.members[key].append(member)

    def ranked(self) -> list[tuple[str, float, dict[str, float]]]:
        rows = [(self.shown[key], round(sum(by.values()), 2), by) for key, by in self.votes.items()]
        return sorted(
            rows,
            key=lambda r: (-r[1], self.rank.get(squash(r[0]), 0), -sum(self.mentions[squash(r[0])].values()), r[0]),
        )


def _direct(echoes: list[Echo], weights: dict[str, float], book: FamilyBook, file_type: str) -> Ballot:
    """Votes from what sources say about the file itself."""
    ballot = Ballot()
    for echo in echoes:
        if echo.state != HIT:
            continue
        weight = weights.get(echo.source, 0.5)
        for name, strength in echo.families.items():
            for family, (certainty, said) in book.read([name], file_type).items():
                ballot.cast(family, echo.source, weight * strength * certainty, said=said)
        # One source may carry dozens of AV labels. Its vote is split by how often each family shows up.
        mined = Counter(family for label in echo.labels for family in book.mined(label, file_type))
        top = max(mined.values(), default=0)
        for family, count in mined.items():
            ballot.cast(family, echo.source, weight * FROM_LABEL * count / top, times=count)
    _rank(ballot, book, file_type)
    return ballot


def _rank(ballot: Ballot, book: FamilyBook, file_type: str) -> None:
    order = {"family": 0, "tool": 0, "unknown": 1, "technique": 2}
    ballot.rank = {key: order[book.kind(shown)] for key, shown in ballot.shown.items()}


def _add_pulses(
    ballot: Ballot, echoes: list[Echo], weights: dict[str, float], book: FamilyBook, file_type: str, lead: str
) -> Ballot:
    """Weak votes from pulses that are no bulk lists and, once there is a leading family, also name it."""
    for echo in echoes:
        told = [book.read(p["families"], file_type) for p in echo.pulses if echo.state == HIT and not is_bulk(p)]
        told = [names for names in told if names and (not lead or lead in names)]
        totals: Counter[str] = Counter()
        said: dict[str, list[str]] = defaultdict(list)
        times: Counter[str] = Counter()
        for names in told:
            for family, (certainty, named) in names.items():
                totals[family] += certainty  # type: ignore[assignment]
                said[family] += named
                times[family] += len(named)  # Metasploit and Meterpreter in one pulse are two mentions
        for family, total in totals.items():
            strength = weights.get(echo.source, 0.5) * FROM_PULSE * total / len(told)
            ballot.cast(family, echo.source, strength, said=said[family], times=times[family], direct=False)
    _rank(ballot, book, file_type)
    return ballot


def consensus(
    echoes: list[Echo], weights: dict[str, float], book: FamilyBook, file_type: str = ""
) -> tuple[list[Family], list[Family]]:
    """Weighted vote across sources. Returns (malware families and tools, strongest first; everything else).

    Techniques, campaigns and names that no list knows and only pulses mention are kept apart,
    so that they never stand in for the family.
    """
    ballot = _direct(echoes, weights, book, file_type)
    # Pulses decide who leads only when nobody spoke about the file itself.
    ranked = ballot.ranked() or _add_pulses(Ballot(), echoes, weights, book, file_type, "").ranked()
    if not ranked:
        return [], []
    ranked = _add_pulses(ballot, echoes, weights, book, file_type, ranked[0][0]).ranked()

    candidates = []
    for name, votes, by_source in ranked:
        key = squash(name)
        members = ballot.members[key]
        malpedia, info = book.about(name, *members)
        kind = book.kind(name)
        weak = not ballot.direct[key]
        candidates.append(
            Family(
                name=name,
                votes=votes,
                sources=sorted(by_source, key=lambda s: -by_source[s]),
                aliases=[
                    a
                    for a in (info.get("name"), *info.get("aliases", []))
                    if a and squash(a) not in {key, *map(squash, members)}
                ],
                description=info.get("about", ""),
                actors=info.get("actors", []),
                link=f"https://malpedia.caad.fkie.fraunhofer.de/details/{malpedia}" if info else "",
                kind=kind,
                members=members,
                mentions=dict(ballot.mentions[key]),
                weak=weak,
            )
        )
    placed = [f for f in candidates if f.kind in ("family", "tool") or (f.kind == "unknown" and not f.weak)]
    others = [f for f in candidates if f not in placed]
    # A stray mention should not sit beside a family that most sources agree on.
    families = [f for f in placed if f.votes >= placed[0].votes * 0.4][:4] if placed else []
    for family in families[1:]:
        family.conflicting = True
    return families, others[:8]
