from __future__ import annotations

import re
import zipfile
from pathlib import Path
from typing import Any

from .models import Finding


HIGH_RISK_PERMISSIONS = [
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.READ_CONTACTS",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
]
URL_RE = re.compile(rb"https?://[^\x00\s\"'<>]{4,200}", re.I)


def analyze_apk(path: str | Path, max_bytes: int) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    details: dict[str, Any] = {"dex_files": [], "native_libraries": [], "permissions_seen": [], "urls": []}
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            details["dex_files"] = [n for n in names if n.lower().endswith(".dex")][:100]
            details["native_libraries"] = [n for n in names if n.startswith("lib/") and n.lower().endswith(".so")][:200]
            chunks = []
            for name in ["AndroidManifest.xml", *details["dex_files"][:3]]:
                try:
                    chunks.append(archive.read(name)[:max_bytes])
                except Exception:
                    pass
            raw = b"\n".join(chunks)
            utf8 = raw.decode("utf-8", errors="ignore")
            utf16 = raw.decode("utf-16le", errors="ignore")
            merged = utf8 + "\n" + utf16
            seen = [permission for permission in HIGH_RISK_PERMISSIONS if permission in merged]
            details["permissions_seen"] = seen
            if len(seen) >= 3:
                findings.append(Finding(
                    engine="apk",
                    label="APK solicita múltiplas permissões sensíveis",
                    risk=1.8,
                    confidence=0.68,
                    description="Foram observadas várias permissões de alto impacto. Elas podem ser legítimas dependendo do aplicativo, por isso são apenas uma heurística.",
                    severity="medium",
                    value=", ".join(seen[:8]),
                    source="guardian_apk_analyzer",
                ))
            details["urls"] = sorted({m.decode("utf-8", errors="ignore") for m in URL_RE.findall(raw)})[:100]
            if len(details["dex_files"]) > 3:
                findings.append(Finding(
                    engine="apk",
                    label="APK com múltiplos arquivos DEX",
                    risk=0.4,
                    confidence=0.45,
                    description="Multidex é comum em aplicativos legítimos, mas foi registrado como característica estrutural para correlação.",
                    severity="info",
                    value=str(len(details["dex_files"])),
                    source="guardian_apk_analyzer",
                ))
    except Exception as exc:
        details["error"] = repr(exc)
    return findings, details
