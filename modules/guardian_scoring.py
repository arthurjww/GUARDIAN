"""Pontuação por grupos disponíveis. Heurística versionada; não é probabilidade calibrada."""

from __future__ import annotations
import json
import math
import os
from collections import defaultdict

VERSION = "adaptive-v2"
DEFAULT_WEIGHTS = {
    "bert": 0.8,
    "text": 0.2,
    "links": 0.65,
    "identity": 0.2,
    "headers": 0.2,
    "pdf": 0.45,
    "images": 0.15,
    "antivirus": 0.6,
}
TYPE_GROUP = {
    "text": "text",
    "sender": "identity",
    "email_header": "headers",
    "link": "links",
    "redirect": "links",
    "typosquatting": "links",
    "pdf": "pdf",
    "image": "images",
    "antivirus": "antivirus",
}
VALID = {"completed", "partial"}


def number(value, default=0.0):
    try:
        value = float(value)
        return value if math.isfinite(value) else default
    except (ValueError, TypeError):
        return default


def weights_config():
    weights = dict(DEFAULT_WEIGHTS)
    raw = os.getenv("GUARDIAN_ADAPTIVE_WEIGHTS", "").strip()
    if raw:
        configured = json.loads(raw)
        if not isinstance(configured, dict) or set(configured) - set(weights):
            raise ValueError("GUARDIAN_ADAPTIVE_WEIGHTS: grupos inválidos")
        for key, value in configured.items():
            value = float(value)
            if not math.isfinite(value) or value <= 0:
                raise ValueError("Os pesos devem ser números positivos e finitos")
            weights[key] = value
    return weights


def adaptive_score(evidence, groups, models=None, antivirus=None):
    weights = weights_config()
    models, antivirus = models or {}, antivirus or {}
    entries = []
    seen = set()
    deltas = defaultdict(list)
    floor, floor_reasons = 0.0, []
    for raw in evidence:
        item = raw.to_dict() if hasattr(raw, "to_dict") else dict(raw)
        group = item.get("score_group") or TYPE_GROUP.get(item.get("type"))
        if item.get("type") == "model":
            group = "pdf" if "pdf_bert" in str(item.get("source")) else "bert"
        if group not in weights:
            continue
        key = (group, item.get("source"), item.get("label"), item.get("value"))
        if key in seen:
            continue
        seen.add(key)
        delta = number(item.get("risk")) * max(
            0.0, min(1.0, number(item.get("confidence"), 0.5))
        )
        item.update(
            group=group,
            weighted_delta=round(delta, 4),
            delta_scope="within_group_before_caps",
        )
        entries.append(item)
        # Model probability is used once at group level, not as another additive finding.
        if item.get("type") != "model":
            deltas[group].append(delta)
        if (
            item.get("source")
            in {"reputation_urls", "reputation_domains", "reputation_file_hashes"}
            and number(item.get("risk")) >= 4
            and number(item.get("confidence")) >= 0.8
        ):
            floor = max(floor, 7.0)
            floor_reasons.append(item.get("label"))

    scores = {}
    for group, state in groups.items():
        if group not in weights or state.get("status") not in VALID:
            continue
        positive = sum(x for x in deltas[group] if x > 0)
        protective = min(2.0, sum(-x for x in deltas[group] if x < 0))
        scores[group] = max(0.0, min(10.0, positive - protective))
    bert = models.get("email_bert") or {}
    if "bert" in scores:
        scores["bert"] = 10 * max(
            0.0, min(1.0, number(bert.get("scam_probability"), 0.5))
        )
    pdf_probs = [
        number(x["scam_probability"])
        for x in (models.get("pdf_bert") or {}).get("files", [])
        if x.get("status") == "used" and x.get("scam_probability") is not None
    ]
    if "pdf" in scores and pdf_probs:
        scores["pdf"] = max(scores["pdf"], 10 * max(pdf_probs))
    av_scores = [
        number(x.get("score"))
        for x in antivirus.get("files", [])
        if x.get("status") == "processed"
    ]
    if "antivirus" in scores and av_scores:
        scores["antivirus"] = max(av_scores)
        if max(av_scores) >= 7.5:
            floor = max(floor, min(10.0, max(av_scores)))
            floor_reasons.append("Anexo com alto risco no Guardian Antivirus")
    # Disponibilidade não significa evidência de legitimidade. Cabeçalhos ou
    # identidade sem sinais direcionais não devem diluir o classificador.
    participants = {
        g for g in scores
        if g in {"bert", "text"}
        or any(delta != 0 for delta in deltas[g])
        or (g == "pdf" and pdf_probs)
        or (g == "antivirus" and av_scores and max(av_scores) > 0)
    }
    denominator = sum(weights[g] for g in participants)
    effective = {g: weights[g] / denominator for g in scores if g in participants} if denominator else {}
    contributions = {g: effective.get(g, 0.0) * scores[g] for g in scores}
    base = sum(contributions.values())

    # Compatibilidade com a pontuação aditiva: grupos contêm pontos de
    # evidência, não probabilidades comparáveis. Sua soma não pode ser
    # substituída somente por uma média. Deduplicação é mantida.
    additive_terms = [
        e for e in entries
        if groups.get(e["group"], {}).get("status") in VALID
    ]
    additive_raw = sum(e["weighted_delta"] for e in additive_terms)
    additive_score = max(0.0, min(10.0, additive_raw))

    # Texto perigoso não se torna benigno por haver metadados ou anexos
    # sem detecção. A avaliação textual continua válida no e-mail completo.
    content_groups = [g for g in ("bert", "text") if g in scores]
    content_denominator = sum(weights[g] for g in content_groups)
    content_weights = {g: weights[g] / content_denominator for g in content_groups} if content_denominator else {}
    content_score = sum(scores[g] * content_weights[g] for g in content_groups)
    candidates = {"adaptive_average": base, "additive_evidence": additive_score,
                  "content_assessment": content_score, "critical_floor": floor}
    decision_basis = max(candidates, key=candidates.get)
    final = round(candidates[decision_basis], 2)
    applicable = {
        g: s for g, s in groups.items() if s.get("status") != "not_applicable"
    }
    complete = sum(s.get("status") == "completed" for s in applicable.values())
    coverage = round(complete / len(applicable), 3) if applicable else 0.0
    status = (
        "inconclusive"
        if not scores
        else ("completed" if complete == len(applicable) else "partial")
    )
    # Coverage and breadth are distinct from the classifier's probability.
    confidence = (
        round(min(0.9, 0.3 + 0.35 * coverage + 0.04 * len(scores)), 2)
        if scores
        else 0.0
    )
    return {
        "version": VERSION,
        "final_score": final,
        "base_score": round(base, 4),
        "method": "adaptive_groups_with_evidence_guard",
        "formula": "max(média adaptativa, soma de evidências únicas, avaliação textual, piso crítico)",
        "decision_basis": decision_basis,
        "score_candidates": {k: round(v, 4) for k, v in candidates.items()},
        "additive_evidence_score": round(additive_score, 4),
        "additive_raw_score": round(additive_raw, 4),
        "content_score": round(content_score, 4),
        "content_weights": {g: round(w, 6) for g, w in content_weights.items()},
        "weights": {g: round(w, 6) for g, w in effective.items()},
        "attribution_note": "weights e groups.contribution descrevem a média adaptativa. A nota final é o maior candidato indicado em score_candidates, identificado por decision_basis. Deltas internos são somados uma única vez no candidato aditivo; os candidatos não são somados entre si.",
        "groups": {
            g: {
                **groups[g],
                "score": round(scores[g], 4),
                "base_weight": weights[g],
                "effective_weight": effective.get(g, 0.0),
                "included_in_average": g in participants,
                "contribution": contributions[g],
            }
            for g in scores
        },
        "categories": {g: round(s, 2) for g, s in scores.items()},
        "positive": [e for e in entries if e["weighted_delta"] > 0],
        "protective": [e for e in entries if e["weighted_delta"] < 0],
        "critical_floor": floor,
        "critical_reasons": sorted(set(floor_reasons)),
        "coverage": coverage,
        "analysis_status": status,
        "confidence_score": confidence,
        "confidence_method": "heuristic_not_calibrated",
    }
