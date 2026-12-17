"""What a file says about itself. Everything here runs locally and nothing is uploaded or executed."""

from __future__ import annotations

import hashlib
import io
import math
import time
import zipfile
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pefile

from .targets import Target

PARSE_LIMIT = 100 * 1024 * 1024  # larger files are hashed but not parsed
MEMBER_LIMIT = 50 * 1024 * 1024
MAX_MEMBERS = 200
MAX_UNPACKED = 500 * 1024 * 1024  # per archive, against zip bombs

MAGIC = (
    (b"\x7fELF", "ELF"),
    (b"%PDF", "PDF document"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE2 document or installer"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"{\\rtf", "RTF document"),
    (b"\x1f\x8b", "gzip archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"MSCF", "CAB archive"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "Windows shortcut"),
    (b"dex\n", "Android DEX"),
    (b"\xca\xfe\xba\xbe", "Java class or Mach-O"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32-bit"),
    (b"#!", "script"),
    (b"\x89PNG", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF8", "GIF image"),
)
EXECUTABLE = {"exe", "dll", "sys", "scr", "com", "cpl", "ocx", "drv", "efi", "pif", "mui", "ax", "tmp", "bin", ""}
DECOY = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "zip", "mp4", "html"}
RUNNABLE = {"exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "hta", "lnk", "ps1", "msi"}


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte. Above about 7.2 means compressed or encrypted."""
    if not data:
        return 0.0
    total = len(data)
    return -sum(n / total * math.log2(n / total) for n in Counter(data).values())


def _pe(data: bytes) -> tuple[dict[str, Any], list[str]]:
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except (pefile.PEFormatError, ValueError, IndexError):
        return {"file_type": "MZ executable"}, []
    traits: list[str] = []
    facts: dict[str, Any] = {}
    try:
        kind = "DLL" if pe.is_dll() else "driver" if pe.OPTIONAL_HEADER.Subsystem == 1 else "executable"
        facts["file_type"] = f"{'PE32+' if pe.PE_TYPE == 0x20B else 'PE32'} {kind}"
        stamp = pe.FILE_HEADER.TimeDateStamp
        if stamp:
            facts["compiled"] = datetime.fromtimestamp(stamp, UTC).strftime("%Y-%m-%d")
            if stamp > time.time() + 86400:
                facts.pop("compiled")
                traits.append("compile time is in the future, so it was forged or is a reproducible build")
        names = [s.Name.rstrip(b"\0").decode("ascii", "replace") for s in pe.sections]
        facts["sections"] = len(names)
        if any(n.startswith("UPX") for n in names):
            facts["packer"] = "UPX"
            traits.append("packed with UPX")
        elif any(s.SizeOfRawData > 4096 and s.Characteristics & 0x20 and s.get_entropy() > 7.2 for s in pe.sections):
            traits.append("code section looks packed or encrypted")
        loose = [n for s, n in zip(pe.sections, names, strict=True) if s.Characteristics & 0xA0000000 == 0xA0000000]
        if loose:
            traits.append(f"section {loose[0]} is both writable and executable")
        directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if len(directories) > 4 and directories[4].Size:
            facts["signature"] = "present, not verified locally"
        pe.parse_data_directories(directories=[1, 14])
        imphash = pe.get_imphash()
        if imphash:
            facts["imphash"] = imphash
        elif kind == "executable":
            traits.append("no import table")
        if len(directories) > 14 and directories[14].Size:
            facts["file_type"] += " (.NET)"
    except (pefile.PEFormatError, AttributeError, ValueError, IndexError, OverflowError, OSError):
        traits.append("malformed PE structure")
    finally:
        pe.close()
    return facts, traits


def inspect(data: bytes, name: str = "") -> tuple[dict[str, Any], list[str]]:
    """Facts and noteworthy traits for a file's contents."""
    facts: dict[str, Any] = {"size": len(data)}
    traits: list[str] = []
    parts = name.lower().rsplit("/", 1)[-1].split(".")
    suffix = parts[-1].strip() if len(parts) > 1 else ""
    if data[:2] == b"MZ":
        more, traits = _pe(data)
        facts.update(more)
        if suffix not in EXECUTABLE:
            traits.append(f"a Windows executable named .{suffix}")
    else:
        facts["file_type"] = next((label for magic, label in MAGIC if data.startswith(magic)), None)
    if facts["file_type"] == "ZIP archive":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                listing = set(archive.namelist())
            if "[Content_Types].xml" in listing:
                facts["file_type"] = "Office document"
                if any(n.endswith("vbaProject.bin") for n in listing):
                    traits.append("contains VBA macros")
            elif "AndroidManifest.xml" in listing:
                facts["file_type"] = "Android APK"
            elif "META-INF/MANIFEST.MF" in listing:
                facts["file_type"] = "Java archive"
        except (zipfile.BadZipFile, ValueError, OSError):
            traits.append("malformed ZIP structure")
    if len(parts) > 2 and suffix in RUNNABLE and parts[-2].strip() in DECOY:
        traits.append(f"double extension .{parts[-2].strip()}.{suffix}")
    facts["entropy"] = round(entropy(data[: 8 * 1024 * 1024]), 2)
    return {k: v for k, v in facts.items() if v not in (None, "")}, traits


def describe(data: bytes, comment: str, name: str) -> Target:
    digests = {kind: hashlib.new(kind, data, usedforsecurity=False).hexdigest() for kind in ("md5", "sha1", "sha256")}
    facts, traits = inspect(data, name)
    return Target(digests["sha256"], comment, digests, facts, traits)


def _members(data: bytes, parent: str) -> Iterator[Target]:
    """Files inside a ZIP, including ones locked with the customary 'infected' password."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            listing = [m for m in archive.infolist() if not m.is_dir()]
            if "[Content_Types].xml" in {m.filename for m in listing}:
                return  # an Office document's parts are not files anyone dropped
            budget = MAX_UNPACKED
            for member in listing[:MAX_MEMBERS]:
                try:
                    with archive.open(member, pwd=b"infected" if member.flag_bits & 1 else None) as handle:
                        content = handle.read(MEMBER_LIMIT + 1)  # trust the stream, not the declared size
                except (RuntimeError, NotImplementedError, zipfile.BadZipFile, OSError, EOFError, ValueError):
                    continue
                budget -= len(content)
                if budget < 0:
                    return
                if len(content) <= MEMBER_LIMIT:
                    yield describe(content, f"{member.filename} in {parent}", member.filename)
    except (zipfile.BadZipFile, ValueError, OSError):
        return


def scan(root: Path, *, archives: bool = True) -> Iterator[Target]:
    """Hash and inspect every regular file under root, looking inside ZIPs as well."""
    paths = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file() and not p.is_symlink())
    seen: set[str] = set()
    for path in paths:
        label = path.name if path == root else str(path.relative_to(root))
        try:
            if path.stat().st_size > PARSE_LIMIT:
                with path.open("rb") as handle:
                    digest = hashlib.file_digest(handle, "sha256").hexdigest()
                found = [Target(digest, label, {"sha256": digest}, {"size": path.stat().st_size})]
            else:
                data = path.read_bytes()
                found = [describe(data, label, path.name)]
                if archives and data.startswith(b"PK\x03\x04"):
                    found += _members(data, label)
        except OSError:
            continue
        for target in found:
            if target.value not in seen:
                seen.add(target.value)
                yield target
