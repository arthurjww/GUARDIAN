from __future__ import annotations

import mimetypes
import zipfile
from pathlib import Path
from typing import Any


MAGIC = [
    (b"MZ", "pe"),
    (b"\x7fELF", "elf"),
    (b"%PDF-", "pdf"),
    (b"PK\x03\x04", "zip"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"),
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"SQLite format 3\x00", "sqlite"),
]

TEXT_EXTENSIONS = {
    ".txt": "text", ".csv": "text", ".json": "json", ".xml": "xml",
    ".html": "html", ".htm": "html", ".js": "script", ".jse": "script",
    ".ps1": "script", ".psm1": "script", ".bat": "script", ".cmd": "script",
    ".vbs": "script", ".vbe": "script", ".wsf": "script", ".wsh": "script",
    ".hta": "script", ".sh": "script", ".bash": "script", ".py": "script",
    ".pyw": "script", ".php": "script", ".pl": "script", ".rb": "script",
}


def _zip_subtype(path: Path) -> str:
    try:
        with zipfile.ZipFile(path) as archive:
            names = {n.replace("\\", "/") for n in archive.namelist()[:5000]}
        if "[Content_Types].xml" in names:
            if any(name.startswith("word/") for name in names):
                return "docx"
            if any(name.startswith("xl/") for name in names):
                return "xlsx"
            if any(name.startswith("ppt/") for name in names):
                return "pptx"
        if "AndroidManifest.xml" in names and any(name.endswith(".dex") for name in names):
            return "apk"
        if "META-INF/MANIFEST.MF" in names:
            return "jar"
    except Exception:
        pass
    return "zip"


def detect_type(path: str | Path) -> dict[str, Any]:
    file_path = Path(path)
    suffix = file_path.suffix.lower()
    mime_hint = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
    with file_path.open("rb") as handle:
        head = handle.read(8192)

    detected = None
    for prefix, kind in MAGIC:
        if head.startswith(prefix):
            detected = kind
            break

    if detected == "zip":
        detected = _zip_subtype(file_path)

    if detected is None:
        if suffix in TEXT_EXTENSIONS:
            detected = TEXT_EXTENSIONS[suffix]
        elif head.startswith(b"#!"):
            detected = "script"
        elif b"<svg" in head.lower()[:2048]:
            detected = "svg"
        else:
            detected = "unknown"

    declared = suffix.lstrip(".") or "none"
    executable_type = detected in {"pe", "elf"}
    masquerade = executable_type and suffix not in {".exe", ".dll", ".sys", ".scr", ".cpl", ".com", ".elf", ".so", ""}

    return {
        "detected_type": detected,
        "declared_extension": declared,
        "mime_hint": mime_hint,
        "magic_mismatch": bool(masquerade),
    }
