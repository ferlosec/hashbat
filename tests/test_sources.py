"""Connectors against reply shapes taken from live answers or vendor documentation."""

import pytest

from hashbat import sources as registry
from hashbat.dates import day
from hashbat.models import BENIGN, MALICIOUS, NEUTRAL, SUSPICIOUS
from hashbat.net import NotFound, Resting
from hashbat.sources.abusech import MalwareBazaar, ThreatFox, UrlHaus, Yaraify
from hashbat.sources.antivirus import MetaDefender, OpenTip, PolySwarm, VirusTotal
from hashbat.sources.base import engines
from hashbat.sources.community import Maltiverse, Misp, Otx, Valhalla
from hashbat.sources.knownfiles import Cymru, Hashlookup, LolDrivers
from hashbat.sources.repositories import MalShare, Mwdb
from hashbat.sources.sandboxes import FileScan, HybridAnalysis, Intezer, Triage

SHA256 = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"
SHA1 = "5ff465afaabcbf0150d1a3ab2c2e74f3a4426467"
MD5 = "84c82835a5d21bbcf75a61706d8ab549"


def test_names_are_unique_and_every_source_explains_itself():
    names = [cls.name for cls in registry.FILE_SOURCES]
    assert len(names) == len(set(names)) == 24
    assert all(cls.title and cls.about and 0 < cls.weight < 1 for cls in registry.FILE_SOURCES)
    assert all(kind in ("sha256", "sha1", "md5") for cls in registry.FILE_SOURCES for kind in cls.accepts)


def test_engine_curve_forgives_one_or_two_detections():
    assert engines(0, 70)[0] == BENIGN
    assert engines(2, 70)[0] == SUSPICIOUS
    assert engines(30, 70)[0] == MALICIOUS
    assert engines(0, 0) == (NEUTRAL, 0.0)


def test_day():
    assert day(1795895061) == "2026-11-28"
    assert day("2021-03-23 14:50:33 UTC") == "2021-03-23"
    assert day(None) == day("soon") == ""


def test_virustotal(answer):
    source = answer(
        VirusTotal,
        {
            "virustotal": {
                "data": {
                    "attributes": {
                        "md5": MD5,
                        "sha1": SHA1,
                        "sha256": SHA256,
                        "size": 10,
                        "meaningful_name": "a.exe",
                        "names": ["a.exe", "b.exe"],
                        "last_analysis_stats": {"malicious": 60, "undetected": 10, "type-unsupported": 4},
                        "last_analysis_results": {"X": {"result": "Ransom:Win32/WannaCrypt"}, "Y": {"result": None}},
                        "popular_threat_classification": {
                            "suggested_threat_label": "ransomware.wannacry",
                            "popular_threat_name": [{"value": "wannacry", "count": 30}],
                        },
                        "signature_info": {
                            "verified": "A certificate was explicitly revoked by its issuer.",
                            "signers": "Evil Ltd; CA",
                        },
                        "first_submission_date": 1494574270,
                        "tags": ["cve-2017-0147"],
                    }
                }
            }
        },
    )
    echo = source.lookup("sha256", SHA256)
    assert echo.detections == (60, 70) and echo.stance == MALICIOUS
    assert echo.families == {"wannacry": 1.0} and echo.facts["signer"] == "Evil Ltd"
    assert echo.flags == ["revoked-cert"] and echo.cves == ["CVE-2017-0147"]
    assert echo.names == ["a.exe", "b.exe"] and echo.first_seen == "2017-05-12"


def test_metadefender_counts_only_engines_that_scanned(answer):
    details = {
        "A": {"scan_result_i": 1, "threat_found": "Emotet"},
        "B": {"scan_result_i": 0},
        "C": {"scan_result_i": 10},
    }
    echo = answer(MetaDefender, {"hash": {"scan_results": {"scan_details": details}}}).lookup("md5", MD5)
    assert echo.detections == (1, 2) and echo.labels == ["Emotet"]


def test_opentip_grey_without_detail_is_a_miss(answer):
    with pytest.raises(NotFound):
        answer(OpenTip, {"hash": {"Zone": "Grey"}}).lookup("md5", MD5)
    echo = answer(
        OpenTip,
        {
            "hash": {
                "Zone": "Red",
                "FileGeneralInfo": {"Size": 5, "Md5": MD5.upper()},
                "DetectionsInfo": [{"DetectionName": "Trojan.Win32.Emotet"}],
            }
        },
    ).lookup("md5", MD5)
    assert echo.stance == MALICIOUS and echo.hashes == {"md5": MD5}


def test_polyswarm(answer):
    echo = answer(
        PolySwarm,
        {
            "search": {
                "result": [
                    {
                        "detections": {"malicious": 7, "total": 9},
                        "polyscore": 0.99,
                        "assertions": [
                            {"verdict": True, "metadata": {"malware_family": "Emotet"}},
                            {"verdict": False, "metadata": {}},
                        ],
                    }
                ]
            }
        },
    ).lookup("md5", MD5)
    assert echo.detections == (7, 9) and echo.labels == ["Emotet"]
    with pytest.raises(NotFound):
        answer(PolySwarm, {"search": {"result": []}}).lookup("md5", MD5)


def test_malwarebazaar_digs_families_out_of_vendor_intel(answer):
    echo = answer(
        MalwareBazaar,
        {
            "mb-api": {
                "query_status": "ok",
                "data": [
                    {
                        "sha256_hash": SHA256,
                        "signature": "Heodo",
                        "tags": ["exe"],
                        "yara_rules": [{"rule_name": "win_emotet"}],
                        "vendor_intel": {
                            "Triage": {"malware_family": "emotet"},
                            "UnpacMe": [{"detections": ["win_emotet_auto"]}],
                        },
                    }
                ],
            }
        },
    ).lookup("sha256", SHA256)
    assert echo.families == {"Heodo": 1.0} and echo.labels == ["emotet", "win_emotet_auto"]


@pytest.mark.parametrize(
    "status,error", [("hash_not_found", NotFound), ("no_results", NotFound), ("unknown_auth_key", Resting)]
)
def test_abusech_statuses(answer, status, error):
    with pytest.raises(error):
        answer(MalwareBazaar, {"mb-api": {"query_status": status}}).lookup("md5", MD5)


def test_threatfox_and_urlhaus_network(answer):
    fox = answer(
        ThreatFox,
        {
            "threatfox": {
                "query_status": "ok",
                "data": [
                    {
                        "id": "1",
                        "ioc": "1.2.3.4:443",
                        "ioc_type": "ip:port",
                        "threat_type": "botnet_cc",
                        "malware_printable": "Emotet",
                        "confidence_level": 100,
                        "tags": None,
                    }
                ],
            }
        },
    ).lookup("md5", MD5)
    assert fox.network == [{"kind": "c2", "value": "1.2.3.4:443"}]
    haus = answer(
        UrlHaus,
        {
            "urlhaus": {
                "query_status": "ok",
                "file_size": "241664",
                "signature": None,
                "urls": [{"url": "http://x.test/a", "url_status": "online", "filename": None}],
            }
        },
    ).lookup("sha256", SHA256)
    assert haus.flags == ["live-delivery"] and haus.facts["size"] == 241664


def test_yaraify_hides_redacted_rules(answer):
    echo = answer(
        Yaraify,
        {
            "yaraify": {
                "query_status": "ok",
                "data": {
                    "metadata": {"md5_hash": MD5},
                    "tasks": [
                        {
                            "clamav_results": ["PUA.Win.Packer.Upx-4"],
                            "static_results": [{"rule_name": "pe_imphash"}],
                            "unpack_results": [{"unpacked_yara_matches": [{"rule_name": "xxx"}]}],
                        }
                    ],
                },
            }
        },
    ).lookup("md5", MD5)
    assert echo.yara == ["pe_imphash"] and echo.stance == SUSPICIOUS


def test_hybrid_analysis_allowlist_beats_verdict(answer):
    echo = answer(HybridAnalysis, {"overview": {"verdict": "malicious", "whitelisted": True}}).lookup("sha256", SHA256)
    assert echo.stance == BENIGN


def test_triage_scores_our_file_and_not_the_parent(answer):
    echo = answer(
        Triage,
        {
            "search": {"data": [{"id": "x-1", "status": "reported", "filename": "outer.zip"}]},
            "overview": {
                "sample": {"md5": "f" * 32},
                "analysis": {"score": 10},
                "targets": [
                    {"md5": MD5, "score": 3, "tags": []},
                    {"md5": "f" * 32, "score": 10, "family": ["trickbot"]},
                ],
            },
        },
    ).lookup("md5", MD5)
    assert echo.stance == BENIGN and not echo.families and echo.hashes == {"md5": MD5}


def test_filescan_ignores_reports_about_other_files(answer):
    row = {
        "state": "success",
        "verdict": "malicious",
        "id": "r",
        "tags": [],
        "date": "2026-01-01",
        "scan_init": {"id": "s"},
    }
    with pytest.raises(NotFound):
        answer(FileScan, {"filescan": {"items": [{**row, "file": {"sha256": "a" * 64}}]}}).lookup("sha256", SHA256)
    tags = [
        {"isMalwareFamilyTag": True, "tag": {"name": "wannacryptor"}},
        {"isMalwareFamilyTag": False, "tag": {"name": "peexe"}},
    ]
    echo = answer(FileScan, {"filescan": {"items": [{**row, "tags": tags, "file": {"sha256": SHA256}}]}}).lookup(
        "sha256", SHA256
    )
    assert echo.families == {"wannacryptor": 1.0} and echo.tags == ["peexe"]


def test_intezer_authenticates_once(answer):
    source = answer(Intezer, {"get-access-token": {"result": "jwt"}, "files": {"result": {"verdict": "trusted"}}})
    assert source.lookup("md5", MD5).stance == BENIGN
    source.lookup("md5", MD5)
    assert sum("token" in url for _, url, _ in source.calls) == 1


def _pulse(**extra):
    return {
        "id": "1",
        "name": "p",
        "tags": [],
        "attack_ids": [],
        "malware_families": [],
        "author": {"username": "x"},
        **extra,
    }


def test_otx_pulses_alone_are_only_suspicious(answer):
    body = {"pulse_info": {"pulses": [_pulse(), _pulse()]}, "false_positive": [{"assessment": "rejected"}]}
    assert answer(Otx, {"otx": body}).lookup("md5", MD5).stance == SUSPICIOUS
    body["false_positive"] = [{"assessment": "accepted"}]
    assert answer(Otx, {"otx": body}).lookup("md5", MD5).stance == BENIGN
    with pytest.raises(NotFound):
        answer(Otx, {"otx": {"pulse_info": {"pulses": []}}}).lookup("md5", MD5)


def test_otx_keeps_pulses_apart_from_what_is_said_about_the_file(answer):
    pulse = _pulse(
        name="Campaign CVE-2017-0144",
        malware_families=[{"display_name": "WannaCry"}],
        indicator_count=885,
        attack_ids=[{"id": "T1003", "name": "Credential Dumping"}],
        adversary="APT 29",
    )
    echo = answer(Otx, {"otx": {"pulse_info": {"pulses": [pulse]}}}).lookup("md5", MD5)
    assert not (echo.families or echo.techniques or echo.actors or echo.cves or echo.reports or echo.labels)
    (kept,) = echo.pulses
    assert kept["families"] == ["WannaCry"] and kept["indicators"] == 885 and kept["adversary"] == "APT 29"
    assert kept["techniques"] == {"T1003": "Credential Dumping"} and kept["cves"] == ["CVE-2017-0144"]


def test_maltiverse_blank_record_is_a_miss(answer):
    with pytest.raises(NotFound):
        answer(Maltiverse, {"maltiverse": {"classification": "neutral", "sha256": SHA256}}).lookup("sha256", SHA256)


def test_misp_reads_galaxies(answer, monkeypatch):
    from hashbat.config import Config
    from hashbat.net import Client

    monkeypatch.setattr(
        Client,
        "json",
        lambda *a, **k: {
            "response": {
                "Attribute": [
                    {
                        "event_id": "7",
                        "to_ids": True,
                        "Event": {"info": "Case"},
                        "Tag": [
                            {"name": 'misp-galaxy:threat-actor="Sofacy"'},
                            {"name": 'misp-galaxy:malpedia="Emotet (Windows)"'},
                            {"name": 'misp-galaxy:mitre-attack-pattern="PowerShell - T1059.001"'},
                            {"name": "tlp:amber"},
                        ],
                    }
                ]
            }
        },
    )
    echo = Misp(Config(), Client(), {"name": "Work SOC", "url": "https://misp.test/", "key": "k"}).lookup("md5", MD5)
    assert echo.source == "misp-worksoc" and echo.actors == ["Sofacy"] and echo.families == {"Emotet": 1.0}
    assert echo.techniques == {"T1059.001": "PowerShell"} and echo.tags == ["tlp:amber"]


def test_valhalla_malshare_mwdb(answer):
    assert answer(Valhalla, {"valhalla": {"status": "success", "results": [{"rulename": "APT_X"}]}}).lookup(
        "sha256", SHA256
    ).yara == ["APT_X"]
    with pytest.raises(NotFound):
        answer(MalShare, {"malshare": {"ERROR": {"CODE": 404, "MESSAGE": "Sample not found"}}}).lookup("md5", MD5)
    echo = answer(
        Mwdb, {"mwdb": {"md5": MD5, "tags": [{"tag": "emotet"}], "latest_config": {"family": "emotet"}}}
    ).lookup("md5", MD5)
    assert echo.stance == MALICIOUS


def test_cymru(answer):
    echo = answer(Cymru, {"dns.google": {"Answer": [{"data": "1795895061 97"}]}}).lookup("md5", MD5)
    assert echo.stance == MALICIOUS and echo.headline.startswith("97%")
    with pytest.raises(NotFound):
        answer(Cymru, {"dns.google": {"Status": 3}}).lookup("md5", MD5)


def test_hashlookup_tells_flagged_from_known(answer):
    good = answer(Hashlookup, {"hashlookup": {"MD5": MD5, "hashlookup:trust": 50, "FileSize": "9"}}).lookup("md5", MD5)
    bad = answer(Hashlookup, {"hashlookup": {"KnownMalicious": "malshare.com", "hashlookup:trust": 30}}).lookup(
        "md5", MD5
    )
    assert (good.stance, bad.stance) == (BENIGN, SUSPICIOUS)
    both = {"KnownMalicious": "malshare.com", "PackageName": "coreutils"}
    assert answer(Hashlookup, {"hashlookup": both}).lookup("md5", MD5).stance == NEUTRAL


def test_loldrivers_indexes_and_caches_the_catalogue(answer):
    source = answer(
        LolDrivers,
        {
            "loldrivers": [
                {
                    "Id": "a",
                    "Category": "vulnerable driver",
                    "MitreID": "T1068",
                    "Tags": ["x.sys"],
                    "KnownVulnerableSamples": [{"MD5": MD5.upper()}],
                },
                {"Id": "b", "Category": "malicious", "Tags": None, "KnownVulnerableSamples": [{"SHA1": SHA1}]},
            ]
        },
    )
    legit, rogue = source.lookup("md5", MD5), source.lookup("sha1", SHA1)
    assert legit.stance == SUSPICIOUS and legit.flags == ["byovd", "abusable"] and "T1068" in legit.techniques
    assert rogue.stance == MALICIOUS and rogue.flags == ["byovd"]
    assert len(source.calls) == 1 and source.dataset.path.exists()
