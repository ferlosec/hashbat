import hashlib
import io
import zipfile

from hashbat.localfile import inspect, scan
from hashbat.targets import Target, classify, extract

MD5 = "1585ad28f7d1e0ca696e6c6c2f1d008a"
SHA1 = "5ff465afaabcbf0150d1a3ab2c2e74f3a4426467"
SHA256 = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"


def test_finds_every_kind_and_keeps_the_comment():
    found = list(extract([f"Emotet;{MD5}", f"{SHA256.upper()},WannaCry, 2017", "no hash here", f"<{SHA1}>"]))
    assert [(t.value, t.kind, t.comment) for t in found] == [
        (MD5, "md5", "Emotet"),
        (SHA256, "sha256", "WannaCry, 2017"),
        (SHA1, "sha1", ""),
    ]


def test_repeats_are_dropped_and_several_per_line_are_kept():
    assert [t.value for t in extract([f"{MD5} {SHA1}", MD5.upper()])] == [MD5, SHA1]


def test_longer_hex_runs_are_not_hashes():
    assert not list(extract(["a1" * 64, MD5 + "0", "deadbeef"]))


def test_hollow_hashes_are_recognised():
    assert Target("d41d8cd98f00b204e9800998ecf8427e").hollow
    assert Target("0" * 64).hollow
    assert not Target(MD5).hollow


def test_hashing_local_files(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "a.bin").write_bytes(b"one")
    (tmp_path / "sub" / "copy.bin").write_bytes(b"one")
    (tmp_path / "sub" / "b.bin").write_bytes(b"two")
    found = list(scan(tmp_path))
    assert [t.value for t in found] == [hashlib.sha256(b).hexdigest() for b in (b"one", b"two")]
    assert found[0].comment == "a.bin"


def test_only_hashes_are_taken_from_text():
    text = f"beacon to 45[.]9.148[.]3:8443 from hxxp://evil[.]com/a.php, dropper {MD5}"
    assert [t.value for t in extract([text])] == [MD5]
    assert not list(extract(["evil.com 45.9.148.3", "http://evil.com/x"], sure=True))


def test_repeats_are_kept_when_asked():
    assert [t.value for t in extract([f"{MD5} {MD5}"], repeats=True)] == [MD5, MD5]


def test_network_indicators_that_sources_report_are_classified():
    assert classify("evil.notarealtld") is None and classify("1.2.3.4") == "ip"
    assert classify("evil.com") == "domain" and classify("http://evil.com/x") == "url"


def test_archives_are_searched_and_traits_noticed(tmp_path):
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as archive:
        archive.writestr("invoice.pdf.exe", b"MZ" + b"\0" * 100)
        archive.writestr("readme.txt", b"hello")
    (tmp_path / "mail.zip").write_bytes(inner.getvalue())
    found = list(scan(tmp_path))
    assert [t.comment for t in found] == ["mail.zip", "invoice.pdf.exe in mail.zip", "readme.txt in mail.zip"]
    assert "double extension .pdf.exe" in found[1].traits and set(found[1].hashes) == {"md5", "sha1", "sha256"}


def test_inspect_survives_junk_and_spots_macros():
    for junk in (b"", b"MZ", b"MZ" + bytes(range(256)) * 20, b"PK\x03\x04broken"):
        assert inspect(junk)[0]["size"] == len(junk)
    document = io.BytesIO()
    with zipfile.ZipFile(document, "w") as archive:
        archive.writestr("[Content_Types].xml", "")
        archive.writestr("word/vbaProject.bin", "")
    assert inspect(document.getvalue(), "a.docm")[1] == ["contains VBA macros"]
    assert inspect(b"MZ" + b"\0" * 99, "photo.jpg")[1] == ["a Windows executable named .jpg"]


def test_comments_keep_their_shape():
    lines = [f"ran a.exe ({MD5}) today", f"x;{MD5};y", f"loaded, hash {SHA1}."]
    comments = [t.comment for t in extract(lines, repeats=True)]
    assert comments == ["ran a.exe (…) today", "x, y", "loaded, hash…."]
