"""Bringing a sample or payload home, carefully.

Nothing fetched is ever opened or run. Samples from malware collections stay in
the encrypted or compressed wrapper they arrive in. Payloads taken straight
from a URL are saved under their hash with a `.malware` suffix and no execute
permission.
"""

from __future__ import annotations

import gzip
import hashlib
import ipaddress
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

from .engine import Engine
from .localfile import describe
from .net import NotFound, SourceError
from .sources.abusech import MalwareBazaar
from .sources.sandboxes import HybridAnalysis
from .targets import Target, host_of

LIMIT = 100 * 1024 * 1024


def _save(folder: Path, name: str, data: bytes) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
    return path


def sample(engine: Engine, sha256: str, folder: Path) -> tuple[Path, str]:
    """Download a sample from the first collection that has it. Returns the path and a note."""
    problems = []
    sources = {type(s): s for s in engine.sources if s.key}
    if bazaar := sources.get(MalwareBazaar):
        try:
            data = engine.client.download(
                "POST", "https://mb-api.abuse.ch/api/v1/", limit=LIMIT, headers={"Auth-Key": bazaar.key},
                data={"query": "get_file", "sha256_hash": sha256},
            )  # fmt: skip
            if data.startswith(b"PK"):
                return _save(folder, f"{sha256}.zip", data), "MalwareBazaar, AES-encrypted ZIP, password: infected"
            problems.append("MalwareBazaar does not have it")
        except (SourceError, NotFound) as exc:
            problems.append(f"MalwareBazaar: {exc or 'not found'}")
    if hybrid := sources.get(HybridAnalysis):
        try:
            data = engine.client.download(
                "GET", f"https://hybrid-analysis.com/api/v2/overview/{sha256}/sample", limit=LIMIT,
                headers={"api-key": hybrid.key, "User-Agent": "Falcon Sandbox"},
            )  # fmt: skip
            if data.startswith(b"\x1f\x8b"):
                path = _save(folder, f"{sha256}.gz", data)
                return path, "Hybrid Analysis, gzip, " + (
                    "hash verified" if verify_gzip(path, sha256) else "HASH MISMATCH"
                )
            problems.append("Hybrid Analysis does not have it")
        except (SourceError, NotFound) as exc:
            problems.append(f"Hybrid Analysis: {exc or 'not found'}")
    raise SourceError("; ".join(problems) or "needs an abusech or hybridanalysis key")


def ping(host: str) -> str:
    """Whether a host answers one ICMP echo, using the system's own ping."""
    program = shutil.which("ping")
    if not program:
        return "no ping program here"
    windows = sys.platform == "win32"
    command = [program, "-n" if windows else "-c", "1", "-w" if windows else "-W", "2000" if windows else "2", host]
    try:
        done = subprocess.run(command, capture_output=True, timeout=6, check=False)  # noqa: S603
    except (subprocess.TimeoutExpired, OSError):
        return "no reply"
    return "answers" if done.returncode == 0 else "no reply"


def _refuse_internal(host: str) -> None:
    """A hostile link must not be able to point us at our own network."""
    try:
        found = {str(row[4][0]) for row in socket.getaddrinfo(host, None)}
    except OSError:
        raise SourceError("the host does not resolve") from None
    if not all(ipaddress.ip_address(a.split("%")[0]).is_global for a in found):
        raise SourceError("the host points at a private address")


def payload(engine: Engine, url: str, folder: Path) -> tuple[Path, Target]:
    """Download what a URL serves. This contacts the attacker's server directly."""
    if not url.lower().startswith(("http://", "https://")):
        raise SourceError("only http and https can be fetched")
    if not engine.client.proxy:
        _refuse_internal(host_of(url))
    try:
        data = engine.client.download(
            "GET", url, limit=LIMIT, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
        )
    except NotFound:
        raise SourceError("the payload is gone (HTTP 404)") from None
    if not data:
        raise SourceError("the server sent an empty reply")
    path = _save(folder, f"{hashlib.sha256(data).hexdigest()}.malware", data)
    return path, describe(data, f"from {url[:150]}", url.split("?")[0].rsplit("/", 1)[-1])


def verify_gzip(path: Path, sha256: str) -> bool:
    """Check a gzip-wrapped sample without writing it out."""
    digest = hashlib.sha256()
    try:
        with gzip.open(path) as handle:
            while chunk := handle.read(1 << 20):
                digest.update(chunk)
    except (OSError, EOFError):
        return False
    return digest.hexdigest() == sha256
