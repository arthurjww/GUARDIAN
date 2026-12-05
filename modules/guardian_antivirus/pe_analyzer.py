from __future__ import annotations

from pathlib import Path
from typing import Any

from .models import Finding
from .utils import shannon_entropy


SUSPICIOUS_IMPORTS = {
    "VirtualAlloc", "VirtualProtect", "WriteProcessMemory", "CreateRemoteThread",
    "WinExec", "ShellExecuteA", "ShellExecuteW", "URLDownloadToFileA", "URLDownloadToFileW",
    "InternetOpenA", "InternetOpenW", "InternetReadFile", "CreateProcessA", "CreateProcessW",
    "SetWindowsHookExA", "SetWindowsHookExW", "RegSetValueExA", "RegSetValueExW",
}


def analyze_pe(path: str | Path) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    details: dict[str, Any] = {"available": False, "imports": [], "sections": []}
    try:
        import pefile  # type: ignore
    except Exception as exc:
        details["error"] = f"pefile não instalado: {exc!r}"
        return findings, details

    try:
        pe = pefile.PE(str(path), fast_load=False)
        details["available"] = True
        details["machine"] = hex(int(pe.FILE_HEADER.Machine))
        details["timestamp"] = int(pe.FILE_HEADER.TimeDateStamp)
        imports = []
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            for imp in entry.imports:
                if imp.name:
                    imports.append(imp.name.decode("utf-8", errors="ignore"))
        details["imports"] = sorted(set(imports))[:500]
        suspicious = sorted(set(imports) & SUSPICIOUS_IMPORTS)
        details["suspicious_imports"] = suspicious
        if len(suspicious) >= 3:
            findings.append(Finding(
                engine="pe",
                label="Combinação de APIs sensíveis em executável",
                risk=min(3.2, 1.0 + len(suspicious) * 0.35),
                confidence=0.72,
                description="O executável importa múltiplas APIs usadas em memória, processos, rede ou persistência. Isoladamente não prova malware.",
                severity="medium",
                value=", ".join(suspicious[:10]),
                source="guardian_pe_analyzer",
            ))
        high_entropy_sections = []
        for section in pe.sections:
            data = section.get_data()
            entropy = round(shannon_entropy(data), 3)
            name = section.Name.rstrip(b"\x00").decode("ascii", errors="ignore") or "section"
            details["sections"].append({"name": name, "size": len(data), "entropy": entropy})
            if len(data) >= 4096 and entropy >= 7.4:
                high_entropy_sections.append(name)
        if high_entropy_sections:
            findings.append(Finding(
                engine="pe",
                label="Seções PE com alta entropia",
                risk=1.0,
                confidence=0.58,
                description="Alta entropia pode indicar empacotamento ou criptografia, embora também ocorra em software legítimo.",
                severity="low",
                value=", ".join(high_entropy_sections[:10]),
                source="guardian_pe_analyzer",
            ))
    except Exception as exc:
        details["error"] = repr(exc)
    return findings, details
