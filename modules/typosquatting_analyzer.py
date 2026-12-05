from __future__ import annotations

import json
import re
import unicodedata
from difflib import SequenceMatcher
from typing import Any, Optional

from guardian_db_extensions import get_conn, init_intelligence_tables


def normalize_domain(domain: str) -> str:
    domain = (domain or "").lower().strip().strip(".")
    if domain.startswith("www."):
        domain = domain[4:]
    try:
        domain = domain.encode("ascii").decode("idna")
    except Exception:
        pass
    return domain


def ascii_fold(value: str) -> str:
    value = unicodedata.normalize("NFKD", value or "")
    return "".join(ch for ch in value if not unicodedata.combining(ch)).lower()


def registrable_hint(domain: str) -> str:
    parts = normalize_domain(domain).split(".")
    if len(parts) <= 2:
        return parts[0] if parts else ""
    if parts[-2:] in [["com", "br"], ["gov", "br"], ["net", "br"], ["org", "br"]]:
        return parts[-3] if len(parts) >= 3 else parts[0]
    return parts[-2]


def _brand_rows() -> list[dict[str, Any]]:
    init_intelligence_tables()
    with get_conn() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM known_brands WHERE is_active = 1").fetchall()]


def _score(domain: str, official: str, brand: str, aliases: list[str]) -> tuple[float, list[str]]:
    d = normalize_domain(domain)
    o = normalize_domain(official)
    if not d or d == o or d.endswith("." + o):
        return 0.0, []

    d_label = ascii_fold(registrable_hint(d))
    o_label = ascii_fold(registrable_hint(o))
    brand_tokens = [ascii_fold(brand).replace(" ", "")] + [ascii_fold(a).replace(" ", "") for a in aliases]

    similarity = SequenceMatcher(None, d_label, o_label).ratio()
    reasons: list[str] = []
    value = similarity

    if similarity >= 0.72:
        reasons.append("nome visualmente semelhante ao domínio oficial")
    if any(token and token in ascii_fold(d).replace("-", "").replace(".", "") for token in brand_tokens):
        reasons.append("nome da marca aparece dentro de um domínio não oficial")
        value = max(value, 0.86)
    if "xn--" in domain.lower():
        reasons.append("domínio internacionalizado/Punycode")
        value = max(value, 0.88)
    if d.count("-") >= 2:
        reasons.append("uso elevado de hífens")
        value = min(1.0, value + 0.04)

    return value, reasons


def analyze_domain(domain: Optional[str]) -> dict[str, Any]:
    if not domain:
        return {"available": True, "match": None, "findings": []}

    best: Optional[dict[str, Any]] = None
    for row in _brand_rows():
        aliases = []
        try:
            aliases = json.loads(row.get("aliases_json") or "[]")
        except Exception:
            pass
        score, reasons = _score(domain, row["official_domain"], row["brand"], aliases)
        if score < 0.72:
            continue
        candidate = {
            "brand": row["brand"],
            "official_domain": row["official_domain"],
            "observed_domain": normalize_domain(domain),
            "similarity": round(score, 4),
            "reasons": reasons,
        }
        if best is None or candidate["similarity"] > best["similarity"]:
            best = candidate

    findings = []
    if best:
        risk = 1.0 + min(1.3, max(0.0, best["similarity"] - 0.72) * 4.5)
        findings.append({
            "type": "typosquatting",
            "label": f"Possível imitação de {best['brand']}",
            "risk": round(risk, 2),
            "confidence": round(min(0.97, 0.62 + best["similarity"] * 0.34), 2),
            "description": "O domínio possui características compatíveis com typosquatting ou brand impersonation: " + "; ".join(best["reasons"]),
            "value": f"{best['observed_domain']} → {best['official_domain']}",
            "source": "typosquatting_analyzer",
        })

    return {"available": True, "match": best, "findings": findings}


def analyze_domains(domains: list[str]) -> dict[str, Any]:
    unique = []
    for domain in domains:
        normalized = normalize_domain(domain)
        if normalized and normalized not in unique:
            unique.append(normalized)
    results = [analyze_domain(domain) for domain in unique]
    matches = [r["match"] for r in results if r.get("match")]
    return {
        "available": True,
        "results": results,
        "matches": matches,
        "findings": [f for r in results for f in r.get("findings", [])],
        "primary_brand": matches[0]["brand"] if matches else None,
    }
