"""What is known about API keys: where to get one, what it looks like, and how to keep it off the screen."""

from __future__ import annotations

import re
from dataclasses import dataclass

MASK = "****"

# Services that document no format get a lenient check: one unbroken string that is not a placeholder.
# Turning away a good key would be worse than letting the service turn away a bad one.
_ANY = r"(?!(?i:your[-_ ]|changeme))[A-Za-z0-9._~+/=:-]{16,2048}"
_ANY_SHAPE = "one unbroken string of at least 16 letters and digits"
_UUID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
_UUID_SHAPE = "36 characters in the form 8-4-4-4-12, such as 01234567-89ab-cdef-0123-456789abcdef"
_HEX64_SHAPE = "64 hexadecimal characters (0-9 and a-f)"


@dataclass(frozen=True)
class Service:
    """One entry under [keys]."""

    title: str
    adds: str
    signup: str
    find: str  # where the key is shown once signed up
    free: str
    limit: str
    pattern: str = _ANY
    shape: str = _ANY_SHAPE


SERVICES: dict[str, Service] = {
    "virustotal": Service(
        "VirusTotal", "70+ antivirus engines, signatures and YARA",
        "https://www.virustotal.com/gui/join-us", "https://www.virustotal.com/gui/my-apikey",
        "yes", "4 requests a minute and 500 a day", r"[0-9a-fA-F]{64}", _HEX64_SHAPE,
    ),
    "abusech": Service(
        "abuse.ch", "MalwareBazaar, ThreatFox, URLhaus and YARAify with one key",
        "https://auth.abuse.ch", "https://auth.abuse.ch",
        "yes", "fair use, no figure published",
    ),
    "otx": Service(
        "AlienVault OTX", "community reports; works without a key, but is throttled",
        "https://otx.alienvault.com", "https://otx.alienvault.com/settings",
        "yes, optional", "no figure published", r"[0-9a-fA-F]{64}", _HEX64_SHAPE,
    ),
    "maltiverse": Service(
        "Maltiverse", "aggregated blocklists; works without a key, with a lower limit",
        "https://maltiverse.com/register", "your profile on https://maltiverse.com",
        "yes, optional", "about 25 requests a day on the free plan",
    ),
    "malshare": Service(
        "MalShare", "public malware repository with sample origins",
        "https://malshare.com/register.php", "the e-mail sent after signing up",
        "yes", "2,000 requests a day",
    ),
    "hybridanalysis": Service(
        "Hybrid Analysis", "Falcon Sandbox verdicts and threat scores",
        "https://hybrid-analysis.com/signup", "https://hybrid-analysis.com/my-account?tab=%23api-key-tab",
        "yes", "shown on your account page",
    ),
    "triage": Service(
        "Triage", "sandbox scores, families and extracted C2 addresses",
        "https://tria.ge/signup", "https://tria.ge/account",
        "yes, for approved accounts", "no figure published",
    ),
    "opentip": Service(
        "Kaspersky OpenTIP", "Kaspersky reputation and detection names",
        "https://opentip.kaspersky.com", "https://opentip.kaspersky.com/token",
        "yes", "2,000 requests a day",
    ),
    "metadefender": Service(
        "MetaDefender", "OPSWAT multi-engine results",
        "https://metadefender.com", "https://metadefender.com/account",
        "yes", "shown on your account page",
    ),
    "polyswarm": Service(
        "PolySwarm", "engine verdicts and PolyScore",
        "https://polyswarm.network", "https://polyswarm.network/account/api-keys",
        "yes", "a daily allowance, shown on your account page",
    ),
    "mwdb": Service(
        "MWDB", "CERT Polska tags and parsed configurations",
        "https://mwdb.cert.pl/register", "your profile on https://mwdb.cert.pl, under API keys",
        "yes, for approved accounts", "no figure published",
    ),
    "joesandbox": Service(
        "Joe Sandbox", "deep sandbox verdicts",
        "https://jbxcloud.joesecurity.org", "your user settings, under API key",
        "limited free plan", "depends on your plan",
    ),
    "intezer": Service(
        "Intezer", "code reuse verdicts and families",
        "https://analyze.intezer.com/create-account", "https://analyze.intezer.com/account-details",
        "limited free plan", "depends on your plan", _UUID, _UUID_SHAPE,
    ),
    "abuseipdb": Service(
        "AbuseIPDB", "crowd reports of attacks, for IP addresses",
        "https://www.abuseipdb.com/register", "https://www.abuseipdb.com/account/api",
        "yes", "1,000 checks a day", r"[0-9a-zA-Z]{80}", "80 letters and digits",
    ),
    "greynoise": Service(
        "GreyNoise", "internet-wide scanners, for IP addresses; works without a key",
        "https://viz.greynoise.io/signup", "https://viz.greynoise.io/account",
        "yes, optional", "50 lookups a week with a business address, 10 a day without a key",
    ),
    "urlscan": Service(
        "urlscan.io", "recent page scans; works without a key, with a lower limit",
        "https://urlscan.io/user/signup", "https://urlscan.io/user/profile",
        "yes, optional", "shown on https://urlscan.io/user/quotas/", _UUID, _UUID_SHAPE,
    ),
    "virusshare": Service(
        "VirusShare", "large malware corpus with archived antivirus results",
        "https://virusshare.com", "your account page on https://virusshare.com",
        "yes, by invitation", "hashbat keeps to 4 requests a minute",
    ),
    "valhalla": Service(
        "Valhalla", "Nextron YARA rule matches",
        "https://valhalla.nextron-systems.com", "your subscription details",
        "no, by subscription", "depends on your subscription",
    ),
}  # fmt: skip

# The order in which 'hashbat init' asks.
MAIN = ("virustotal", "abusech", "otx", "maltiverse", "malshare", "hybridanalysis")

# Sources that have no key at all: name -> (title, where it lives, what it adds)
KEYLESS = {
    "filescan": ("FileScan.IO", "https://www.filescan.io", "emulation verdicts"),
    "cymru": ("Team Cymru MHR", "https://hash.cymru.com", "antivirus detection rate"),
    "hashlookup": ("CIRCL hashlookup", "https://hashlookup.circl.lu", "known software"),
    "loldrivers": ("LOLDrivers", "https://www.loldrivers.io", "vulnerable Windows drivers"),
    "bootloaders": ("Bootloaders.io", "https://www.bootloaders.io", "revoked bootloaders"),
    "feodo": ("Feodo Tracker", "https://feodotracker.abuse.ch", "botnet command servers"),
    "spamhaus": ("Spamhaus DROP", "https://www.spamhaus.org", "criminal networks"),
    "shodan": ("Shodan InternetDB", "https://internetdb.shodan.io", "open ports"),
    "dshield": ("SANS ISC DShield", "https://isc.sans.edu", "attack reports"),
    "dns": ("DNS", "https://dns.google", "addresses"),
    "asn": ("Team Cymru ASN", "https://www.team-cymru.com", "network owner"),
    "rdap": ("RDAP", "https://rdap.org", "registrar and domain age"),
    "tor": ("Tor exit list", "https://check.torproject.org", "Tor exits"),
}


def check(name: str, key: str) -> str:
    """Say what is wrong with a key's format, without repeating the key. Empty when it looks right."""
    service = SERVICES.get(name)
    if service is None or re.fullmatch(service.pattern, key):
        return ""
    spaced = " with spaces" if re.search(r"\s", key) else ""
    return f"expected {service.shape}, got {len(key)} character{'s' * (len(key) != 1)}{spaced}"


def variable(name: str) -> str:
    return f"HASHBAT_{name.upper()}_KEY"


def mask(key: str) -> str:
    """The last four characters, or nothing at all of a key too short to spare them."""
    return MASK + key[-4:] if len(key) >= 12 else MASK


_guarded: set[str] = set()


def guard(*secrets: str) -> None:
    """Remember secrets so that `redact` can take them out of anything printed later."""
    _guarded.update(s for s in secrets if len(s) >= 6)


def redact(text: str) -> str:
    for secret in sorted(_guarded, key=len, reverse=True):
        text = text.replace(secret, mask(secret))
    return text
