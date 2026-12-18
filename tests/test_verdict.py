from hashbat.correlate import clusters
from hashbat.families import FamilyBook, consensus
from hashbat.models import BENIGN, ERROR, HIT, MALICIOUS, MISS, SUSPICIOUS, Echo
from hashbat.sources.base import Source
from hashbat.targets import Target
from hashbat.verdict import conclude, weigh

MD5 = "84c82835a5d21bbcf75a61706d8ab549"


def src(weight, lineage=""):
    source = Source.__new__(Source)
    source.weight, source.lineage = weight, lineage
    return source


SOURCES = {"a": src(0.9), "b": src(0.8), "c": src(0.85, "x"), "d": src(0.85, "x"), "known": src(0.85)}


def hit(name, stance, confidence, **extra):
    return Echo(name, HIT, stance, confidence, **extra)


def finding(echoes, book, value=MD5):
    return conclude(Target(value), {"md5": value}, echoes, SOURCES, book)


def test_silence_is_unknown_and_never_clean(book):
    result = finding([Echo("a", MISS), Echo("b", ERROR, headline="timed out")], book)
    assert result.rating == "unknown" and "not a clean bill" in result.summary and "1 source failed" in result.summary
    assert "nothing can be said" in finding([Echo("a", ERROR)], book).summary


def test_independent_sources_reinforce_but_shared_lineage_barely_does():
    alone = weigh([hit("c", MALICIOUS, 0.6)], SOURCES)[0]
    related = weigh([hit("c", MALICIOUS, 0.6), hit("d", MALICIOUS, 0.6)], SOURCES)[0]
    independent = weigh([hit("c", MALICIOUS, 0.6), hit("b", MALICIOUS, 0.6)], SOURCES)[0]
    assert alone < related < independent


def test_points_add_up_to_the_score():
    for extra in ([], ["abusable"]):
        score, _, reasons, _ = weigh(
            [hit("a", MALICIOUS, 0.9, flags=extra), hit("b", SUSPICIOUS, 0.7), hit("known", BENIGN, 0.7)], SOURCES
        )
        assert abs(sum(r.points for r in reasons) - score) <= 2


def test_known_good_software_is_clean_and_conflict_is_flagged():
    assert weigh([hit("known", BENIGN, 0.7)], SOURCES)[1] == "clean"
    _, rating, _, flags = weigh([hit("a", MALICIOUS, 0.9), hit("known", BENIGN, 0.7)], SOURCES)
    assert rating != "clean" and "contested" in flags


def test_abusable_driver_stays_suspicious_and_gets_no_family(book):
    loud = [
        hit("a", MALICIOUS, 1, families={"Emotet": 1.0}),
        hit("b", MALICIOUS, 1),
        hit("c", SUSPICIOUS, 0.9, flags=["byovd", "abusable"]),
    ]
    result = finding(loud, book)
    assert result.rating == "suspicious" and not result.families and "legitimate driver" in result.summary
    assert weigh([hit("c", SUSPICIOUS, 0.1, flags=["abusable"])], SOURCES)[1] == "suspicious"


def test_family_vote_unifies_aliases(book):
    votes, _ = consensus(
        [
            hit("a", MALICIOUS, 1, families={"Heodo": 1.0}),
            hit("b", MALICIOUS, 1, labels=["Trojan:Win32/Emotet.DN", "Gen:Variant.Agent"]),
        ],
        {"a": 0.9, "b": 0.8},
        book,
    )
    assert (
        [f.name for f in votes] == ["Emotet"] and votes[0].sources == ["a", "b"] and votes[0].actors == ["MUMMY SPIDER"]
    )


def test_family_lookup_prefers_the_platform_and_skips_generic_words(book):
    assert book.find("mirai", "ELF 32-bit") == "elf.mirai" and book.find("mirai", "PE32") == "win.mirai"
    assert book.mine("HEUR:Trojan.Win32.Generic") == set()


def test_actor_and_tag_noise_is_dropped(book):
    result = finding(
        [
            hit(
                "a",
                MALICIOUS,
                0.9,
                families={"wcry": 1.0},
                actors=["Lazarus Group", "wiper"],
                tags=["ransomware", "emotet", "wannacry"],
            )
        ],
        book,
    )
    assert result.actors == ["Lazarus Group"] and result.tags == ["ransomware", "wannacry"]


def test_clusters(book):
    other = "1585ad28f7d1e0ca696e6c6c2f1d008a"
    c2 = [{"kind": "c2", "value": "1.2.3.4:443"}]
    batch = [
        finding([hit("a", MALICIOUS, 0.9, facts={"imphash": "i" * 32}, network=c2)], book, value)
        for value in (MD5, other)
    ]
    assert {(c.kind, len(c.members)) for c in clusters(batch)} == {("imphash", 2), ("c2", 2)}
    assert not clusters(batch[:1])


def pulse(families=(), indicators=10, **extra):
    return {
        "title": "a campaign", "link": f"https://x.test/{families}{indicators}", "date": "2026-01-01",
        "indicators": indicators, "families": list(families), "techniques": {}, "adversary": "", "cves": [], **extra,
    }  # fmt: skip


def test_pulses_that_are_dumps_or_about_another_family_are_ignored(book):
    noise = {"techniques": {"T1003": "Credential Dumping"}, "adversary": "Lazarus Group", "cves": ["CVE-2017-0144"]}
    pulses = [
        pulse(["Mirai"], 500, techniques={"T1498": "Denial of Service"}),
        pulse(["Mirai"], 501, **noise),
        pulse(["WannaCry"], 20, **noise),
    ]
    result = finding([hit("a", MALICIOUS, 0.9, families={"Mirai": 1.0}), hit("b", MALICIOUS, 0.9, pulses=pulses)], book)
    assert [f.name for f in result.families] == ["Mirai"] and list(result.techniques) == ["T1498"]
    assert not result.actors and not result.cves and len(result.reports) == 1
    assert list(result.ignored.values()) == ["bulk list of 501 indicators", "is about WannaCryptor, not Mirai"]


def test_pulses_never_outvote_what_is_said_about_the_file(book):
    pulses = [pulse(["Emotet", "Mirai"])] * 20 + [pulse(["Emotet"])] * 20
    direct = hit("b", MALICIOUS, 0.9, families={"Mirai": 0.6})
    votes, _ = consensus([direct, hit("a", MALICIOUS, 1, pulses=pulses)], {"a": 0.9, "b": 0.8}, book)
    assert votes[0].name == "Mirai" and not votes[0].conflicting and votes[0].sources == ["b", "a"]
    assert not votes[0].weak and votes[0].mentions == {"b": 1, "a": 20}


def test_raw_labels_become_family_names(book):
    label = "DDoS:Linux/Gafgyt.YA!MTB"
    assert book.is_label(label) and not book.is_label("Cobalt Strike") and not book.is_label("Agent")
    assert book.names(label) == {"Gafgyt": 0.8} and book.names("Bashlite") == {"Gafgyt": 1.0}
    result = finding([hit("a", MALICIOUS, 0.9, families={label: 1.0, "Unix.Trojan.Mystery-71-0": 1.0})], book)
    assert [f.name for f in result.families] == ["Gafgyt"]
    assert result.labels == [label, "Unix.Trojan.Mystery-71-0"] and result.origins["labels"][label] == ["a"]
    blank = FamilyBook(None, {})  # the family list could not be loaded
    assert blank.mined(label) == {"Gafgyt"} and blank.mined("Unix.Trojan.Mirai-7100807-0") == {"Mirai"}


def test_spellings_of_one_actor_are_one_actor(book):
    result = finding(
        [
            hit("a", MALICIOUS, 0.9, families={"Emotet": 1.0}, actors=["MUMMYSPIDER", "Mummy-Spider"]),
            hit("b", MALICIOUS, 0.9, actors=["Mummy Spider", "Lazarus Group"]),
        ],
        book,
    )
    assert result.actors == ["MUMMYSPIDER", "Lazarus Group"]
    assert [a["actor"] for a in result.attribution] == ["MUMMY SPIDER", "Lazarus Group"]
    assert "named in reports on a, b" in result.attribution[0]["basis"]
