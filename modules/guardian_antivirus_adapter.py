"""Adaptador entre Guardian Antivirus e o formato de evidências do Guardian."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from guardian_antivirus import GuardianAntivirus


_engine = None


def get_engine() -> GuardianAntivirus:
    global _engine
    if _engine is None:
        _engine = GuardianAntivirus()
    return _engine


def antivirus_finding_to_guardian(item: dict[str, Any], filename: str) -> dict[str, Any]:
    return {
        "type": "antivirus",
        "label": item.get("label") or "Evidência do Guardian Antivirus",
        "risk": float(item.get("risk") or 0),
        "confidence": float(item.get("confidence") or 0.5),
        "description": item.get("description") or "",
        "value": item.get("value") or filename,
        "source": item.get("source") or f"guardian_antivirus:{item.get('engine') or 'engine'}",
        "severity": item.get("severity") or "info",
    }


def scan_for_guardian(file_path: str, filename: str | None = None) -> dict[str, Any]:
    result = get_engine().scan(file_path)
    display = filename or Path(file_path).name
    evidence = [antivirus_finding_to_guardian(item, display) for item in result.get("findings") or []]
    return {
        "analysis_type": "file",
        "score": float(result.get("score") or 0),
        "risk_score": float(result.get("score") or 0),
        "confidence_score": float(result.get("confidence") or 0.35),
        "classification": {
            "high_risk": "high_risk",
            "suspicious": "medium_risk",
            "elevated": "medium_risk",
            "low_risk": "low_risk",
        }.get(str(result.get("verdict")), "low_risk"),
        "risk_level": {
            "high_risk": "high",
            "suspicious": "medium",
            "elevated": "medium",
            "low_risk": "low",
        }.get(str(result.get("verdict")), "low"),
        "summary": result.get("verdict_label") or "Análise de arquivo concluída.",
        "evidence": evidence,
        "recommendations": recommendations(result),
        "antivirus": result,
        "technical": {"antivirus": result},
    }


def recommendations(result: dict[str, Any]) -> list[str]:
    score = float(result.get("score") or 0)
    if score >= 7.5:
        return [
            "Não execute nem abra o arquivo em um sistema de produção.",
            "Isole ou remova o arquivo e confirme sua origem por um canal confiável.",
            "Revise as assinaturas e evidências apontadas pelo Guardian Antivirus.",
        ]
    if score >= 2.5:
        return [
            "Trate o arquivo com cautela e confirme sua origem antes de abri-lo.",
            "Considere análise adicional em ambiente isolado se o contexto justificar.",
        ]
    return [
        "Nenhuma ameaça forte foi identificada, mas ausência de detecção não garante segurança.",
        "Mantenha o sistema atualizado e confirme a origem do arquivo quando houver dúvida.",
    ]
