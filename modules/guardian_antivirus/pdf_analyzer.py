from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .models import Finding


TOKENS = {
    b"/JavaScript": ("JavaScript incorporado no PDF", 2.6, 0.84),
    b"/JS": ("Ação JavaScript no PDF", 2.2, 0.76),
    b"/OpenAction": ("Ação automática ao abrir PDF", 1.7, 0.72),
    b"/Launch": ("Ação /Launch no PDF", 3.8, 0.92),
    b"/EmbeddedFile": ("Arquivo incorporado no PDF", 1.5, 0.68),
    b"/RichMedia": ("Conteúdo RichMedia no PDF", 1.4, 0.64),
    b"/AA": ("Ações adicionais no PDF", 1.2, 0.60),
    b"/AcroForm": ("Formulário interativo no PDF", 0.7, 0.55),
}
URL_RE = re.compile(rb"https?://[^\s<>\)\]\}]+", re.I)


def analyze_pdf(path: str | Path, max_bytes: int) -> tuple[list[Finding], dict[str, Any]]:
    raw = Path(path).read_bytes()[:max_bytes]
    findings: list[Finding] = []
    hits = []
    for token, (label, risk, confidence) in TOKENS.items():
        count = raw.count(token)
        if count:
            hits.append({"token": token.decode("ascii", errors="ignore"), "count": count})
            findings.append(Finding(
                engine="pdf",
                label=label,
                risk=risk,
                confidence=confidence,
                description="A estrutura do PDF contém um recurso ativo ou incorporado que merece inspeção adicional.",
                severity="high" if risk >= 3 else "medium" if risk >= 1.2 else "low",
                value=str(count),
                source="guardian_pdf_analyzer",
            ))
    urls = [m.decode("utf-8", errors="ignore") for m in URL_RE.findall(raw)[:50]]
    return findings, {"tokens": hits, "urls": sorted(set(urls)), "bytes_analyzed": len(raw)}
