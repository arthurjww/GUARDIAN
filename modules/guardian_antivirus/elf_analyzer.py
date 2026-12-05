from __future__ import annotations

from pathlib import Path
from typing import Any

from .models import Finding


SUSPICIOUS_SYMBOLS = {
    "ptrace", "mprotect", "dlopen", "system", "popen", "execve", "fork",
    "connect", "socket", "setuid", "setgid", "chmod", "unlink",
}


def analyze_elf(path: str | Path) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    details: dict[str, Any] = {"available": False, "symbols": [], "sections": []}
    try:
        from elftools.elf.elffile import ELFFile  # type: ignore
    except Exception as exc:
        details["error"] = f"pyelftools não instalado: {exc!r}"
        return findings, details

    try:
        with Path(path).open("rb") as handle:
            elf = ELFFile(handle)
            details.update({
                "available": True,
                "class": int(elf.elfclass),
                "little_endian": bool(elf.little_endian),
                "machine": str(elf.header.get("e_machine")),
                "type": str(elf.header.get("e_type")),
                "entrypoint": int(elf.header.get("e_entry") or 0),
            })
            symbols = set()
            for section in elf.iter_sections():
                details["sections"].append(str(section.name))
                if section.__class__.__name__ == "SymbolTableSection":
                    try:
                        for symbol in section.iter_symbols():
                            if symbol.name:
                                symbols.add(str(symbol.name))
                    except Exception:
                        pass
            details["symbols"] = sorted(symbols)[:500]
            suspicious = sorted(symbols & SUSPICIOUS_SYMBOLS)
            details["suspicious_symbols"] = suspicious
            if len(suspicious) >= 4:
                findings.append(Finding(
                    engine="elf",
                    label="Conjunto de símbolos sensíveis em ELF",
                    risk=1.5,
                    confidence=0.62,
                    description="O binário referencia múltiplas funções relacionadas a processos, memória, privilégios ou rede. Isso é contextual e não prova malware sozinho.",
                    severity="medium",
                    value=", ".join(suspicious[:12]),
                    source="guardian_elf_analyzer",
                ))
    except Exception as exc:
        details["error"] = repr(exc)
    return findings, details
