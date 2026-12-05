from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable

CATEGORY_MAP = {
    "email_header": "Identity",
    "sender": "Identity",
    "typosquatting": "Identity",
    "link": "Fraud",
    "redirect": "Fraud",
    "text": "Content",
    "model": "Content",
    "pdf": "Content",
    "image": "Content",
    "file": "Malware",
    "antivirus": "Malware",
    "yara": "Signatures",
    "hash": "Signatures",
    "archive": "Archive",
    "static": "Static Analysis",
}


def explain_score(evidence: Iterable[Any], final_score: float) -> dict[str, Any]:
    positive = []
    protective = []
    categories: dict[str, float] = defaultdict(float)

    for raw in evidence or []:
        if hasattr(raw, "to_dict"):
            item = raw.to_dict()
        elif isinstance(raw, dict):
            item = dict(raw)
        else:
            continue

        risk = float(item.get("risk") or 0)
        confidence = float(item.get("confidence") or 0.5)
        weighted = round(risk * confidence, 3)
        entry = {
            "label": item.get("label") or "Evidência",
            "type": item.get("type") or "unknown",
            "risk": round(risk, 3),
            "confidence": round(confidence, 3),
            "weighted_delta": weighted,
            "description": item.get("description") or "",
            "value": item.get("value"),
            "source": item.get("source") or "rule",
        }
        category = CATEGORY_MAP.get(entry["type"], "Other")
        categories[category] += max(0.0, weighted)
        (positive if weighted >= 0 else protective).append(entry)

    positive.sort(key=lambda x: x["weighted_delta"], reverse=True)
    protective.sort(key=lambda x: x["weighted_delta"])

    category_scores = {
        category: round(min(10.0, value), 2)
        for category, value in categories.items()
    }

    return {
        "final_score": round(float(final_score), 2),
        "method": "evidence_weighted",
        "formula": "sum(risk × confidence), limitado ao intervalo 0–10",
        "positive": positive,
        "protective": protective,
        "categories": category_scores,
    }
