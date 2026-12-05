from __future__ import annotations

from .models import Finding, ScanResult


def score_findings(findings: list[Finding], children: list[ScanResult]) -> tuple[float, float, str, str]:
    positive = sum(max(0.0, item.weighted_risk) for item in findings)
    protective = sum(abs(min(0.0, item.weighted_risk)) for item in findings)
    score = max(0.0, min(10.0, positive - protective))

    # Evidências dominantes não devem ser diluídas por sinais protetivos fracos.
    if any(item.engine == "hash" and item.risk >= 9 for item in findings):
        score = max(score, 9.8)
    if any(item.engine == "yara" and item.severity == "critical" for item in findings):
        score = max(score, 8.8)
    if children:
        score = max(score, max(child.score for child in children))

    weighted = sum(abs(item.weighted_risk) for item in findings)
    child_conf = max([child.confidence for child in children] or [0.0])
    confidence = min(0.98, max(0.35, 0.38 + min(weighted / 12.0, 0.42) + min(len(findings) * 0.025, 0.12), child_conf * 0.95))

    score = round(score, 2)
    confidence = round(confidence, 2)
    if score >= 7.5:
        return score, confidence, "high_risk", "Alto risco de malware"
    if score >= 5.0:
        return score, confidence, "suspicious", "Arquivo suspeito"
    if score >= 2.5:
        return score, confidence, "elevated", "Risco elevado"
    return score, confidence, "low_risk", "Nenhuma ameaça forte identificada"
