from __future__ import annotations

import base64
import re
from pathlib import Path
from typing import Any

from .models import Finding


PATTERNS = [
    ("PowerShell EncodedCommand", r"(?i)(?:-|/)encodedcommand\b|\s-enc\s+[A-Za-z0-9+/=]{20,}", 3.0, 0.86),
    ("PowerShell download/execução", r"(?i)\b(?:invoke-webrequest|downloadstring|downloadfile|start-bitstransfer)\b", 2.2, 0.78),
    ("Execução dinâmica", r"(?i)\b(?:eval|exec|invoke-expression|iex)\s*[\( ]", 1.7, 0.68),
    ("Shell/processo externo", r"(?i)\b(?:cmd\.exe|powershell\.exe|wscript\.exe|cscript\.exe|rundll32\.exe|regsvr32\.exe)\b", 1.5, 0.66),
    ("Persistência no Windows", r"(?i)\\CurrentVersion\\Run(?:Once)?\b|schtasks\s+/create", 2.4, 0.82),
    ("Desativação de segurança", r"(?i)(?:Set-MpPreference.+DisableRealtimeMonitoring|Add-MpPreference.+ExclusionPath|sc\s+stop\s+WinDefend)", 4.0, 0.92),
    ("Download por utilitário nativo", r"(?i)\b(?:certutil|bitsadmin|curl|wget)\b.{0,80}(?:https?://|-urlcache)", 2.1, 0.77),
]

URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.I)
BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{120,}={0,2}(?![A-Za-z0-9+/])")


def analyze_script(path: str | Path, max_bytes: int) -> tuple[list[Finding], dict[str, Any]]:
    raw = Path(path).read_bytes()[:max_bytes]
    text = raw.decode("utf-8", errors="ignore")
    findings: list[Finding] = []
    matched = []
    for label, pattern, risk, confidence in PATTERNS:
        if re.search(pattern, text):
            matched.append(label)
            findings.append(Finding(
                engine="script",
                label=label,
                risk=risk,
                confidence=confidence,
                description="O script contém uma combinação frequentemente observada em execução, download, persistência ou ofuscação maliciosa.",
                severity="high" if risk >= 3 else "medium",
                source="guardian_script_analyzer",
            ))

    blobs = BASE64_RE.findall(text)
    valid_blobs = 0
    for blob in blobs[:10]:
        try:
            base64.b64decode(blob, validate=True)
            valid_blobs += 1
        except Exception:
            pass
    if valid_blobs:
        findings.append(Finding(
            engine="script",
            label="Bloco Base64 extenso",
            risk=1.0,
            confidence=0.58,
            description="Foi encontrado conteúdo codificado em Base64. Pode ser legítimo, mas é comum em ofuscação de scripts.",
            severity="low",
            value=str(valid_blobs),
            source="guardian_script_analyzer",
        ))

    urls = sorted(set(URL_RE.findall(text)))[:50]
    return findings, {
        "text_bytes_analyzed": len(raw),
        "patterns": matched,
        "base64_blobs": valid_blobs,
        "urls": urls,
    }
