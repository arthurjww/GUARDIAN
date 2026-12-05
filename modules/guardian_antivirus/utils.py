from __future__ import annotations

import hashlib
import math
from pathlib import Path
from typing import BinaryIO


def file_hashes(path: str | Path) -> dict[str, str]:
    md5 = hashlib.md5(usedforsecurity=False)
    sha1 = hashlib.sha1(usedforsecurity=False)
    sha256 = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for value in data:
        counts[value] += 1
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts if count)


def file_entropy(path: str | Path, max_bytes: int = 2 * 1024 * 1024) -> float:
    with Path(path).open("rb") as handle:
        return round(shannon_entropy(handle.read(max_bytes)), 4)


def copy_limited(source: BinaryIO, destination: BinaryIO, max_bytes: int, chunk_size: int = 1024 * 1024) -> int:
    total = 0
    while True:
        chunk = source.read(min(chunk_size, max_bytes - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError("expanded_size_limit")
        destination.write(chunk)
    return total


def safe_member_name(name: str) -> bool:
    """Rejeita path traversal, caminhos absolutos e nomes vazios."""
    if not name or "\x00" in name:
        return False
    normalized = name.replace("\\", "/")
    if normalized.startswith("/"):
        return False
    parts = [part for part in normalized.split("/") if part not in {"", "."}]
    if not parts or any(part == ".." for part in parts):
        return False
    if len(parts[0]) >= 2 and parts[0][1] == ":":  # caminho Windows C:\\...
        return False
    return True


def clean_display_name(name: str, fallback: str = "arquivo") -> str:
    name = (name or "").replace("\\", "/").split("/")[-1].strip()
    return name[:240] or fallback
