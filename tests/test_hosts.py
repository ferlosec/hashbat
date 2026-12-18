"""Host sources, driven by canned replies in the shape each service really sends."""

import pytest

from hashbat.cache import Cache
from hashbat.config import Config
from hashbat.engine import Engine, trails
from hashbat.exploits import CveBook
from hashbat.models import BENIGN, HIT, MALICIOUS, NEUTRAL, SUSPICIOUS, Echo
from hashbat.net import Client, NotFound
from hashbat.sources import hosts
from hashbat.sources.antivirus import VirusTotalHost
from hashbat.sources.base import Source
from hashbat.targets import Target

IP = "185.220.101.1"
SHA256 = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"


def test_product_names():
    assert hosts.product("cpe:/a:f5:nginx:1.18.0") == "nginx 1.18.0"
    assert hosts.product("cpe:2.3:o:linux:linux_kernel:*:*") == "linux kernel"


def test_dns_and_asn(answer):
    dns = answer(hosts.Dns, {"resolve": {"Status": 0, "Answer": [{"type": 5, "data": "x."}, {"type": 1, "data": IP}]}})
    echo = dns.lookup("domain", "evil.com")
    assert echo.headline == f"resolves to {IP}" and echo.network == [{"kind": "resolves", "value": IP}]
    gone = answer(hosts.Dns, {"resolve": {"Status": 3}})
    with pytest.raises(NotFound):
        gone.lookup("domain", "evil.com")
    reply = {"Status": 0, "Answer": [{"type": 16, "data": '"60729 | 185.220.101.0/24 | DE | ripencc | 2017-12-19"'}]}
    asn = answer(hosts.Network, {"resolve": reply}).lookup("ip", IP)
    assert asn.facts["asn"] == 60729 and asn.facts["country"] == "DE"


def test_rdap_flags_young_domains_and_asks_for_the_registered_name(answer):
    entity = {
        "roles": ["registrar"],
        "vcardArray": ["vcard", [["fn", {}, "text", "NameCo"]]],
        "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@name.co"]]]}],
    }
    event = {"eventAction": "registration", "eventDate": "2999-01-01T00:00:00Z"}
    source = answer(hosts.Rdap, {"rdap.org": {"events": [event], "entities": [entity]}})
    echo = source.lookup("domain", "login.evil.com")
    assert source.calls[0][1].endswith("/domain/evil.com") and echo.stance == SUSPICIOUS
    assert echo.flags == ["new-domain"] and echo.facts["abuse_contact"] == "abuse@name.co"


def test_shodan_greynoise_dshield(answer):
    shodan = answer(hosts.Shodan, {"internetdb": {"ports": [22, 443], "tags": ["c2"], "vulns": ["CVE-2021-44228"]}})
    echo = shodan.lookup("ip", IP)
    assert echo.stance == MALICIOUS and echo.cves == ["CVE-2021-44228"] and echo.facts["ports"] == "22, 443"
    riot = answer(hosts.GreyNoise, {"greynoise": {"riot": True, "noise": False, "name": "Google Public DNS"}})
    assert riot.lookup("ip", "8.8.8.8").stance == BENIGN
    quiet = answer(hosts.GreyNoise, {"greynoise": {"riot": False, "noise": False}})
    with pytest.raises(NotFound):
        quiet.lookup("ip", IP)
    feeds = {
        "torexit": {"lastseen": "2999-01-01"},
        "blocklistde22": {"lastseen": "2999-01-01"},
        "old": {"lastseen": "2001-01-01"},
    }
    isc = answer(hosts.Dshield, {"isc.sans": {"ip": {"threatfeeds": feeds, "attacks": 3}}})
    assert isc.lookup("ip", IP).tags == ["blocklistde22"]


def test_threatfox_ignores_addresses_that_merely_contain_ours(answer):
    row = {"id": 1, "malware_printable": "Cobalt Strike", "threat_type": "botnet_cc", "confidence_level": 100}
    rows = [
        {**row, "ioc": "185.220.101.10:443"},
        {**row, "ioc": f"{IP}:443", "malware_samples": [{"sha256_hash": SHA256}]},
    ]
    echo = answer(hosts.ThreatFoxHost, {"threatfox": {"query_status": "ok", "data": rows}}).lookup("ip", IP)
    assert len(echo.network) == 1 and echo.flags == ["c2-server"]
    other = answer(hosts.ThreatFoxHost, {"threatfox": {"query_status": "ok", "data": rows[:1]}})
    with pytest.raises(NotFound):
        other.lookup("ip", IP)


def test_urlhaus_abused_site_is_not_called_malicious(answer):
    reply = {
        "query_status": "ok", "url_count": "1", "blacklists": {"spamhaus_dbl": "abused_legit_malware"},
        "urls": [{"url": "https://github.com/x.exe", "url_status": "online", "tags": None}],
    }  # fmt: skip
    echo = answer(hosts.UrlHausHost, {"/host/": reply}).lookup("domain", "github.com")
    assert echo.stance == SUSPICIOUS and echo.flags == ["live-delivery"]


def test_virustotal_abuseipdb_otx_hosts(answer):
    stats = {"malicious": 12, "suspicious": 0, "undetected": 30, "harmless": 50}
    vt = answer(VirusTotalHost, {"/urls/": {"data": {"attributes": {"last_analysis_stats": stats}}}})
    assert vt.lookup("url", "http://evil.com/a").detections == (12, 92)
    assert vt.calls[0][1].endswith("/urls/aHR0cDovL2V2aWwuY29tL2E")
    abuse = answer(
        hosts.AbuseIpDb, {"abuseipdb": {"data": {"abuseConfidenceScore": 100, "totalReports": 9, "isTor": True}}}
    )
    assert abuse.lookup("ip", IP).stance == MALICIOUS
    popular = {"validation": [{"name": "Whitelisted domain"}], "pulse_info": {"count": 50, "pulses": []}}
    assert answer(hosts.OtxHost, {"otx": popular}).lookup("domain", "google.com").stance == BENIGN
    with pytest.raises(NotFound):
        answer(hosts.OtxHost, {"otx": {**popular, "pulse_info": {}}}).lookup("url", "https://google.com/x")


def test_blocklists_are_matched_by_network(answer, monkeypatch):
    text = '{"cidr":"185.220.101.0/24","sblid":"SBL1"}\n{"type":"metadata"}\n'

    class Reply:
        pass

    Reply.text = text
    monkeypatch.setattr(Client, "request", lambda *_, **__: Reply)
    source = hosts.Spamhaus(Config(), Client())
    assert "SBL1" in source.lookup("ip", IP).headline
    with pytest.raises(NotFound):
        source.lookup("ip", "9.9.9.9")


class Stub(Source):
    name = title = about = "stub"
    accepts = ("ip", "domain")

    def lookup(self, kind, value):
        self.asked = (kind, value)
        return Echo("stub", HIT, BENIGN, 0.8, "popular", flags=["popular"])


def test_a_url_on_a_popular_site_is_not_cleared_by_the_site(book):
    stub = Stub(Config(), Client())
    engine = Engine(Config(), Cache(None), host_sources=[stub], book=book, cves=CveBook(None, {}))
    assert engine.check(Target("github.com")).rating == "clean"
    finding = engine.check(Target("https://github.com/x/evil.exe"))
    assert stub.asked == ("domain", "github.com") and finding.rating != "clean"
    assert finding.echoes[0].stance == NEUTRAL and not finding.flags


def test_trails_lead_from_a_file_to_its_servers(book):
    class Feed(Stub):
        accepts = ("sha256",)

        def lookup(self, kind, value):
            links = [
                ("c2", "45.9.148.3:8443"),
                ("contacted", "update.microsoft.com"),
                ("delivery", "http://evil.com/a"),
            ]
            return Echo("stub", HIT, MALICIOUS, 1, network=[{"kind": k, "value": v} for k, v in links])

    engine = Engine(Config(), Cache(None), sources=[Feed(Config(), Client())], book=book, cves=CveBook(None, {}))
    assert [t.value for t in trails(engine.check(Target(SHA256)))] == ["45.9.148.3", "http://evil.com/a"]


def test_history_reports_moves_but_not_outages(book, tmp_path):
    states = [
        Echo("stub", "miss"), Echo("stub", HIT, MALICIOUS, 1, families={"Emotet": 1}), Echo("stub", "error"),
        Echo("stub", HIT, MALICIOUS, 1, families={"Emotet": 1}),
    ]  # fmt: skip

    class Moody(Stub):
        def lookup(self, kind, value):
            echo = states.pop(0)
            if echo.state == "miss":
                raise NotFound
            if echo.state == "error":
                raise KeyError
            return echo

    cache = Cache(tmp_path / "h.db")
    engine = Engine(
        Config(), cache, host_sources=[Moody(Config(), Client())], book=book, cves=CveBook(None, {}), refresh=True
    )
    changes = [engine.check(Target("evil.com")).change for _ in range(4)]
    assert changes[0] == "" and "now known to stub" in changes[1] and "Emotet" in changes[1]
    assert changes[2] == changes[3] == ""
    partial = Engine(Config(), cache, host_sources=[], book=book, cves=CveBook(None, {}))
    assert partial.check(Target("evil.com")).change == ""
    assert len(cache.history("evil.com")) == 2


def test_cves_are_ranked_by_exploitation(monkeypatch):
    kev = {"CVE-2017-0144": {"name": "EternalBlue", "added": "", "ransomware": True}}
    ranked = CveBook(None, kev).rank(["CVE-2000-0001", "CVE-2017-0144"])
    assert ranked[0]["id"] == "CVE-2017-0144" and ranked[0]["ransomware"] and not ranked[1]["exploited"]
