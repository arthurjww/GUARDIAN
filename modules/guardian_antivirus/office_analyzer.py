from __future__ import annotations

import re
import zipfile
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from .models import Finding


MACRO_NAMES = {"vbaProject.bin", "vbaData.xml"}
EMBEDDED_PREFIXES = ("word/embeddings/", "xl/embeddings/", "ppt/embeddings/")


def analyze_openxml(path: str | Path) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    details: dict[str, Any] = {"macros": [], "embedded_objects": [], "external_relationships": []}
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            macros = [n for n in names if Path(n).name in MACRO_NAMES or n.lower().endswith("vbaproject.bin")]
            embedded = [n for n in names if n.startswith(EMBEDDED_PREFIXES)]
            details["macros"] = macros[:100]
            details["embedded_objects"] = embedded[:100]
            if macros:
                findings.append(Finding(
                    engine="office",
                    label="Documento Office contém macro VBA",
                    risk=2.3,
                    confidence=0.80,
                    description="Macros podem automatizar tarefas legítimas, mas também são um vetor comum de malware.",
                    severity="medium",
                    value=str(len(macros)),
                    source="guardian_office_analyzer",
                ))
            if embedded:
                findings.append(Finding(
                    engine="office",
                    label="Objetos incorporados no documento",
                    risk=1.4,
                    confidence=0.68,
                    description="O documento contém objetos incorporados que podem carregar conteúdo executável ou documentos adicionais.",
                    severity="medium",
                    value=str(len(embedded)),
                    source="guardian_office_analyzer",
                ))
            for name in names:
                if not name.endswith(".rels"):
                    continue
                try:
                    data = archive.read(name)
                    root = ElementTree.fromstring(data)
                except Exception:
                    continue
                for rel in root.iter():
                    if rel.attrib.get("TargetMode") == "External":
                        target = rel.attrib.get("Target", "")
                        details["external_relationships"].append(target)
            if details["external_relationships"]:
                findings.append(Finding(
                    engine="office",
                    label="Relacionamentos externos em Office",
                    risk=1.0,
                    confidence=0.62,
                    description="O documento referencia recursos externos. Isso pode ser legítimo, mas também pode ser usado para carregar conteúdo remoto.",
                    severity="low",
                    value=str(len(details["external_relationships"])),
                    source="guardian_office_analyzer",
                ))
    except Exception as exc:
        details["error"] = repr(exc)
    return findings, details


def analyze_ole(path: str | Path, max_bytes: int) -> tuple[list[Finding], dict[str, Any]]:
    raw = Path(path).read_bytes()[:max_bytes]
    findings: list[Finding] = []
    indicators = []
    for needle in (b"VBA", b"AutoOpen", b"Document_Open", b"Workbook_Open", b"Shell", b"CreateObject"):
        if needle.lower() in raw.lower():
            indicators.append(needle.decode("ascii", errors="ignore"))
    if len(indicators) >= 2:
        findings.append(Finding(
            engine="office",
            label="Indicadores de macro em documento OLE",
            risk=2.0,
            confidence=0.68,
            description="Foram encontrados indicadores compatíveis com automação/macro em um documento Office legado.",
            severity="medium",
            value=", ".join(indicators[:8]),
            source="guardian_office_analyzer",
        ))
    return findings, {"ole_indicators": indicators, "bytes_analyzed": len(raw)}
