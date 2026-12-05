from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


PACKAGE_ROOT = Path(__file__).resolve().parent


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except Exception:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except Exception:
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class AntivirusConfig:
    rules_dir: Path = Path(os.getenv("GUARDIAN_AV_RULES_DIR", str(PACKAGE_ROOT / "rules")))
    signature_db: Path = Path(os.getenv("GUARDIAN_AV_SIGNATURE_DB", "storage/guardian_antivirus/signatures.db"))
    temp_dir: Path = Path(os.getenv("GUARDIAN_AV_TEMP_DIR", "storage/guardian_antivirus/tmp"))

    max_file_bytes: int = _env_int("GUARDIAN_AV_MAX_FILE_BYTES", 128 * 1024 * 1024)
    max_total_expanded_bytes: int = _env_int("GUARDIAN_AV_MAX_EXPANDED_BYTES", 256 * 1024 * 1024)
    max_archive_member_bytes: int = _env_int("GUARDIAN_AV_MAX_ARCHIVE_MEMBER_BYTES", 64 * 1024 * 1024)
    max_archive_files: int = _env_int("GUARDIAN_AV_MAX_ARCHIVE_FILES", 1000)
    max_archive_depth: int = _env_int("GUARDIAN_AV_MAX_ARCHIVE_DEPTH", 4)
    max_compression_ratio: float = _env_float("GUARDIAN_AV_MAX_COMPRESSION_RATIO", 150.0)
    max_text_bytes: int = _env_int("GUARDIAN_AV_MAX_TEXT_BYTES", 2 * 1024 * 1024)
    yara_timeout_seconds: int = _env_int("GUARDIAN_AV_YARA_TIMEOUT", 10)

    enable_hash_db: bool = _env_bool("GUARDIAN_AV_HASH_DB", True)
    enable_yara: bool = _env_bool("GUARDIAN_AV_YARA", True)
    enable_static: bool = _env_bool("GUARDIAN_AV_STATIC", True)
    enable_archives: bool = _env_bool("GUARDIAN_AV_ARCHIVES", True)

    def ensure_dirs(self) -> None:
        self.signature_db.parent.mkdir(parents=True, exist_ok=True)
        self.temp_dir.mkdir(parents=True, exist_ok=True)
        self.rules_dir.mkdir(parents=True, exist_ok=True)
