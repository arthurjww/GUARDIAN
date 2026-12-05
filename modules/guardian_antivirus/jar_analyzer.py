from __future__ import annotations

import zipfile
from pathlib import Path
from typing import Any

from .models import Finding


def analyze_jar(path: str | Path) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    details: dict[str, Any] = {"class_count": 0, "main_class": None, "manifest": {}}
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            details["class_count"] = sum(1 for n in names if n.endswith(".class"))
            try:
                manifest = archive.read("META-INF/MANIFEST.MF").decode("utf-8", errors="ignore")
                for line in manifest.splitlines():
                    if ":" in line:
                        key, value = line.split(":", 1)
                        details["manifest"][key.strip()] = value.strip()
                details["main_class"] = details["manifest"].get("Main-Class")
            except Exception:
                pass
            embedded_exec = [n for n in names if n.lower().endswith((".exe", ".dll", ".so", ".dylib", ".ps1", ".bat", ".cmd"))]
            details["embedded_executables"] = embedded_exec[:100]
            if embedded_exec:
                findings.append(Finding(
                    engine="jar",
                    label="JAR contém binários/scripts incorporados",
                    risk=1.3,
                    confidence=0.62,
                    description="O pacote Java contém conteúdo executável adicional. Isso pode ser legítimo, mas merece inspeção.",
                    severity="medium",
                    value=str(len(embedded_exec)),
                    source="guardian_jar_analyzer",
                ))
    except Exception as exc:
        details["error"] = repr(exc)
    return findings, details
