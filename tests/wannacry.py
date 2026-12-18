"""A fully known file, built from mocked source answers: the reference for the default layout."""

from hashbat.models import HIT, MALICIOUS, MISS, SUSPICIOUS, Echo, Family, Finding, Reason
from hashbat.verdict import file_links

SHA256 = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"
SHA1 = "5ff465afaabcbf0150d1a3ab2c2e74f3a4426467"
MD5 = "84c82835a5d21bbcf75a61706d8ab549"
TAGS = ["exploit", "packed", "ransomware", "rootkit", "masquerade"]
FORMATS = ["peexe", "pe32", "overlay", "32bits", "gui", "exe", "native", "signed", "assembly", "x86", "file",
           "executable", "msil", "console", "zip"]  # fmt: skip

TARGET = f"""\
 MALICIOUS 98   high confidence | 5 of 8 sources agree
 WannaCryptor  ransomware, worm spreads via EternalBlue (malpedia)

 File      WannaCry.exe | Windows executable | 3.4 MB
 SHA256    {SHA256}
 SHA1      {SHA1}
 MD5       {MD5}
 Seen      2018-02-05 to 2026-12-15

 Verdicts  filescan    malicious   2 reports                  +31
           cymru       malicious   97% AV detection rate      +30
           maltiverse  malicious   4 feeds, AV ratio 94%      +22
           hashlookup  suspicious  in malshare.com collection  +7
           otx         suspicious  50+ pulses, 47 ignored      +7
           not known to: urlscan, loldrivers, bootloaders

 Tags      exploit, packed, ransomware, rootkit, masquerade (+15)
 CVEs      CVE-2017-0147 exploited by ransomware (CISA KEV)
 Open      VirusTotal  MalwareBazaar  Triage  Filescan
"""


def wannacry() -> Finding:
    pulses = [{"link": f"https://otx.alienvault.com/pulse/{n}", "name": f"pulse {n}"} for n in range(50)]
    echoes = [
        Echo("filescan", HIT, MALICIOUS, 0.9, "likely malicious, 2 reports", cves=["CVE-2017-0147"],
             link="https://www.filescan.io/uploads/x/reports/y/overview"),
        Echo("cymru", HIT, MALICIOUS, 0.9, "97% AV detection rate", evidence="AV 97%"),
        Echo("maltiverse", HIT, MALICIOUS, 0.8, "malicious, listed by 4 feeds, AV ratio 94%"),
        Echo("hashlookup", HIT, SUSPICIOUS, 0.4, "in the malshare.com collection"),
        Echo("otx", HIT, SUSPICIOUS, 0.3, "50+ pulses", pulses=pulses),
        *(Echo(name, MISS) for name in ("urlscan", "loldrivers", "bootloaders")),
    ]  # fmt: skip
    finding = Finding(SHA256, hashes={"sha256": SHA256, "sha1": SHA1, "md5": MD5}, rating="malicious", score=98)
    finding.echoes = echoes
    finding.reasons = [
        Reason(source, MALICIOUS if points > 20 else SUSPICIOUS, points, "")
        for source, points in (("filescan", 31), ("cymru", 30), ("maltiverse", 22), ("hashlookup", 7), ("otx", 7))
    ]
    finding.families = [
        Family("WannaCryptor", 4.0, ["filescan", "maltiverse"], aliases=["WannaCry", "Wcry"],
               description="ransomware, worm spreads via EternalBlue. It encrypts files and asks for a ransom.")
    ]  # fmt: skip
    finding.names = ["WannaCry.exe", "Endermanch@WannaCrypt0r.exe"]
    finding.facts = {"file_type": "application/x-dosexec", "size": 3514368}
    finding.first_seen, finding.last_seen = "2018-02-05", "2026-12-15 08:12:00"
    finding.tags = [*TAGS, *FORMATS]
    finding.cves = [{"id": "CVE-2017-0147", "name": "SMBv1", "exploited": True, "ransomware": True, "epss": 0.9,
                     "origin": "filescan"}]  # fmt: skip
    finding.ignored = {p["link"]: "bulk list" for p in pulses[:47]}
    finding.pivots = file_links(SHA256, echoes)
    return finding
