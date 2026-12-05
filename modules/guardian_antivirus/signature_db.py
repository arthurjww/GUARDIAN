from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Iterable, Optional


SCHEMA = """
CREATE TABLE IF NOT EXISTS malware_hashes (
    hash TEXT PRIMARY KEY,
    hash_type TEXT NOT NULL,
    file_size INTEGER,
    malware_name TEXT NOT NULL,
    family TEXT,
    source TEXT NOT NULL,
    confidence REAL DEFAULT 1.0,
    metadata_json TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_malware_hash_type ON malware_hashes(hash_type);
CREATE INDEX IF NOT EXISTS idx_malware_family ON malware_hashes(family);
CREATE INDEX IF NOT EXISTS idx_malware_source ON malware_hashes(source);
"""


def connect(path: str | Path) -> sqlite3.Connection:
    db_path = Path(path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.executescript(SCHEMA)
    return conn


def hash_type(value: str) -> Optional[str]:
    value = str(value or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]+", value):
        return None
    if len(value) == 32:
        return "md5"
    if len(value) == 40:
        return "sha1"
    if len(value) == 64:
        return "sha256"
    return None


def lookup(db_path: str | Path, hashes: dict[str, str]) -> Optional[dict]:
    if not Path(db_path).exists():
        return None
    values = [value.lower() for value in hashes.values() if value]
    if not values:
        return None
    placeholders = ",".join("?" for _ in values)
    with connect(db_path) as conn:
        row = conn.execute(
            f"SELECT * FROM malware_hashes WHERE hash IN ({placeholders}) LIMIT 1",
            values,
        ).fetchone()
    if not row:
        return None
    result = dict(row)
    try:
        result["metadata"] = json.loads(result.pop("metadata_json") or "{}")
    except Exception:
        result["metadata"] = {}
    return result


def upsert_many(db_path: str | Path, rows: Iterable[dict]) -> int:
    count = 0
    with connect(db_path) as conn:
        for item in rows:
            value = str(item.get("hash") or "").lower().strip()
            kind = item.get("hash_type") or hash_type(value)
            name = str(item.get("malware_name") or item.get("name") or "Known.Malware").strip()
            if not value or not kind:
                continue
            conn.execute(
                """
                INSERT INTO malware_hashes
                (hash, hash_type, file_size, malware_name, family, source, confidence, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(hash) DO UPDATE SET
                    hash_type=excluded.hash_type,
                    file_size=COALESCE(excluded.file_size, malware_hashes.file_size),
                    malware_name=excluded.malware_name,
                    family=COALESCE(excluded.family, malware_hashes.family),
                    source=excluded.source,
                    confidence=excluded.confidence,
                    metadata_json=excluded.metadata_json
                """,
                (
                    value,
                    kind,
                    item.get("file_size"),
                    name,
                    item.get("family"),
                    item.get("source") or "import",
                    float(item.get("confidence") or 1.0),
                    json.dumps(item.get("metadata") or {}, ensure_ascii=False),
                ),
            )
            count += 1
        conn.commit()
    return count


def import_clamav_hash_file(
    db_path: str | Path,
    source_path: str | Path,
    *,
    source: str | None = None,
) -> int:
    """Importa ClamAV .hdb/.hsb/.mdb/.msb no formato hash:size:name."""
    rows = []
    path = Path(source_path)
    source_tag = source or f"clamav:{path.name}"
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(":", 2)
            if len(parts) != 3:
                continue
            digest, size, name = parts
            kind = hash_type(digest)
            if not kind:
                continue
            try:
                file_size = int(size)
            except Exception:
                file_size = None
            rows.append(
                {
                    "hash": digest,
                    "hash_type": kind,
                    "file_size": file_size,
                    "malware_name": name,
                    "family": None,
                    "source": source_tag,
                    "confidence": 1.0,
                }
            )
    return upsert_many(db_path, rows)


def _split_generic_line(line: str) -> tuple[str, str] | None:
    line = line.strip().lstrip("\ufeff")
    if not line or line.startswith("#"):
        return None
    for delimiter in (",", ";", "\t"):
        if delimiter in line:
            left, right = line.split(delimiter, 1)
            if hash_type(left):
                return left.strip(), right.strip() or "Known.Malware"
    parts = line.split(None, 1)
    if parts and hash_type(parts[0]):
        return parts[0], parts[1].strip() if len(parts) > 1 else "Known.Malware"
    return None


def import_generic_hash_file(
    db_path: str | Path,
    source_path: str | Path,
    *,
    source: str | None = None,
) -> int:
    """Importa TXT/CSV contendo MD5/SHA1/SHA256 e nome opcional."""
    path = Path(source_path)
    source_tag = source or f"admin:{path.name}"
    rows = []
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            parsed = _split_generic_line(line)
            if not parsed:
                continue
            digest, name = parsed
            rows.append(
                {
                    "hash": digest,
                    "hash_type": hash_type(digest),
                    "malware_name": name,
                    "source": source_tag,
                    "confidence": 1.0,
                }
            )
    return upsert_many(db_path, rows)


def import_json_hash_file(
    db_path: str | Path,
    source_path: str | Path,
    *,
    source: str | None = None,
) -> int:
    path = Path(source_path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, dict):
        payload = (
            payload.get("hashes")
            or payload.get("items")
            or payload.get("signatures")
            or []
        )
    if not isinstance(payload, list):
        raise ValueError("JSON precisa conter uma lista de assinaturas.")

    source_tag = source or f"admin:{path.name}"
    rows = []
    for item in payload:
        if isinstance(item, str):
            rows.append(
                {
                    "hash": item,
                    "malware_name": "Known.Malware",
                    "source": source_tag,
                }
            )
            continue
        if not isinstance(item, dict):
            continue
        row = dict(item)
        row["hash"] = (
            row.get("hash")
            or row.get("sha256")
            or row.get("sha1")
            or row.get("md5")
        )
        row["malware_name"] = (
            row.get("malware_name")
            or row.get("name")
            or row.get("signature")
            or "Known.Malware"
        )
        row["source"] = source_tag
        rows.append(row)
    return upsert_many(db_path, rows)


def database_stats(db_path: str | Path, *, sources_limit: int = 12) -> dict:
    path = Path(db_path)
    if not path.exists():
        return {
            "total": 0,
            "by_type": {},
            "sources": [],
            "families": 0,
            "size_bytes": 0,
        }

    with connect(path) as conn:
        total = int(conn.execute("SELECT COUNT(*) FROM malware_hashes").fetchone()[0])
        by_type = {
            str(row[0]): int(row[1])
            for row in conn.execute(
                "SELECT hash_type, COUNT(*) FROM malware_hashes GROUP BY hash_type"
            )
        }
        sources = [
            {"source": str(row[0]), "total": int(row[1])}
            for row in conn.execute(
                """
                SELECT source, COUNT(*) AS total
                FROM malware_hashes
                GROUP BY source
                ORDER BY total DESC
                LIMIT ?
                """,
                (sources_limit,),
            )
        ]
        families = int(
            conn.execute(
                """
                SELECT COUNT(DISTINCT family)
                FROM malware_hashes
                WHERE family IS NOT NULL AND TRIM(family) != ''
                """
            ).fetchone()[0]
        )

    return {
        "total": total,
        "by_type": by_type,
        "sources": sources,
        "families": families,
        "size_bytes": path.stat().st_size if path.exists() else 0,
    }


def delete_source(db_path: str | Path, source: str) -> int:
    if not source:
        return 0
    with connect(db_path) as conn:
        cur = conn.execute("DELETE FROM malware_hashes WHERE source = ?", (source,))
        conn.commit()
        return int(cur.rowcount or 0)