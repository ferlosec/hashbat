"""Bringing a sample home, carefully.

Nothing fetched is ever opened or run. Samples from malware collections stay in
the encrypted or compressed wrapper they arrive in.
"""

from __future__ import annotations

import gzip
import hashlib
import os
from pathlib import Path

from .engine import Engine
from .net import NotFound, SourceError
from .sources.abusech import MalwareBazaar
from .sources.sandboxes import HybridAnalysis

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
