from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .models import Finding
from .apk_analyzer import analyze_apk
from .elf_analyzer import analyze_elf
from .jar_analyzer import analyze_jar
from .office_analyzer import analyze_ole, analyze_openxml
from .pdf_analyzer import analyze_pdf
from .pe_analyzer import analyze_pe
from .script_analyzer import analyze_script
from .utils import file_entropy


DANGEROUS_EXTENSIONS = {"exe", "dll", "scr", "com", "cpl", "msi", "sys", "ps1", "vbs", "js", "hta", "lnk"}
DOCUMENT_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "txt"}


def analyze_static(path: str | Path, type_info: dict[str, Any], max_text_bytes: int) -> tuple[list[Finding], dict[str, Any]]:
    file_path = Path(path)
    kind = str(type_info.get("detected_type") or "unknown")
    declared = str(type_info.get("declared_extension") or "")
    findings: list[Finding] = []
    details: dict[str, Any] = {"generic": {}, "specialized": {}}

    entropy = file_entropy(file_path)
    details["generic"]["entropy"] = entropy

    parts = file_path.name.lower().split(".")
    if len(parts) >= 3 and parts[-1] in DANGEROUS_EXTENSIONS and parts[-2] in DOCUMENT_EXTENSIONS:
        findings.append(Finding(
            engine="static",
            label="Dupla extensão potencialmente enganosa",
            risk=1.8,
            confidence=0.88,
            description="O nome do arquivo termina com uma extensão executável após uma extensão visualmente associada a documento ou imagem.",
            severity="medium",
            value=file_path.name,
            source="guardian_static_analyzer",
        ))

    if bool(type_info.get("magic_mismatch")):
        findings.append(Finding(
            engine="static",
            label="Extensão incompatível com o tipo real",
            risk=2.6,
            confidence=0.94,
            description="O conteúdo binário indica executável, mas a extensão apresentada sugere outro tipo de arquivo.",
            severity="high",
            value=f".{declared} → {kind}",
            source="guardian_type_detector",
        ))

    if kind in {"pe", "elf"} and entropy >= 7.65:
        findings.append(Finding(
            engine="static",
            label="Executável com entropia global elevada",
            risk=0.9,
            confidence=0.52,
            description="O arquivo pode estar compactado, criptografado ou empacotado. Isso não é malicioso por si só.",
            severity="low",
            value=str(entropy),
            source="guardian_static_analyzer",
        ))

    if kind == "pe":
        items, info = analyze_pe(file_path)
        findings.extend(items)
        details["specialized"]["pe"] = info
    elif kind == "elf":
        items, info = analyze_elf(file_path)
        findings.extend(items)
        details["specialized"]["elf"] = info
    elif kind == "pdf":
        items, info = analyze_pdf(file_path, max_text_bytes)
        findings.extend(items)
        details["specialized"]["pdf"] = info
    elif kind == "apk":
        items, info = analyze_apk(file_path, max_text_bytes)
        findings.extend(items)
        details["specialized"]["apk"] = info
    elif kind == "jar":
        items, info = analyze_jar(file_path)
        findings.extend(items)
        details["specialized"]["jar"] = info
    elif kind in {"docx", "xlsx", "pptx"}:
        items, info = analyze_openxml(file_path)
        findings.extend(items)
        details["specialized"]["office"] = info
    elif kind == "ole":
        items, info = analyze_ole(file_path, max_text_bytes)
        findings.extend(items)
        details["specialized"]["office"] = info
    elif kind == "script":
        items, info = analyze_script(file_path, max_text_bytes)
        findings.extend(items)
        details["specialized"]["script"] = info

    return findings, details
