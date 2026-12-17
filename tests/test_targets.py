import hashlib
import io
import zipfile

import pytest

from hashbat.localfile import inspect, scan
from hashbat.targets import Target, classify, extract, registered_domain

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


def values(text, **options):
    return [t.value for t in extract(text.splitlines(), hosts=True, **options)]


@pytest.mark.parametrize(
    "text,found",
    [
        ("hxxp://evil[.]com/a.php?x=1.", ["http://evil.com/a.php?x=1"]),
        ("beacon to 45[.]9.148[.]3:8443", ["45.9.148.3"]),
        ("see www.bad-site(dot)co.uk, again", ["www.bad-site.co.uk"]),
        ("2001:4860:4860::8888 answered at 12:30:45", ["2001:4860:4860::8888"]),
        ("ran setup.py and kernel32.dll from backup.zip", []),
        ("the domain backup[.]zip dropped setup.py", ["backup.zip"]),
        ("seen at http://evil.com/ today", ["evil.com"]),
        ("10.0.0.5 and 192.168.1.1 and 999.1.1.1 and 1.2.3.4.5", []),
        ("mail me@corp.com about C:\\tools\\x.com", []),
        ("docs at https://example.com/x", []),
        ("http://[2001:4860:4860::8888]/x", ["http://[2001:4860:4860::8888]/x"]),
        ("http://[broken/ http://", []),
    ],
)
def test_hosts_in_prose(text, found):
    assert values(text) == found


def test_typed_indicators_are_taken_literally():
    assert values("backup.zip", sure=True) == ["backup.zip"]
    assert values("http://evil.com/x", sure=True) == ["http://evil.com/x"]
    assert next(extract(["10.0.0.5"], hosts=True, sure=True)).hollow
    assert values(f"{MD5} {MD5}", repeats=True) == [MD5, MD5]


def test_hosts_are_left_alone_unless_asked_for():
    assert not list(extract(["evil.com 45.9.148.3"]))


def test_classify_and_registered_domain():
    assert classify("evil.notarealtld") is None and classify("1.2.3.4") == "ip"
    assert registered_domain("a.b.evil.co.uk") == "evil.co.uk" and registered_domain("cdn.evil.io") == "evil.io"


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
