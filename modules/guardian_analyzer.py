"""
GUARDIAN AI - Guardian Analyzer
===============================

Motor central de análise para o sistema de e-mail do Guardian.

Objetivo desta primeira versão:
- Receber um e-mail já salvo no banco (`guardian_emails`);
- Coletar links, PDFs e imagens vinculados;
- Aplicar regras explicáveis de risco;
- Consultar reputação local de e-mails, domínios, URLs, arquivos e imagens;
- Gerar score 0-10, classificação, confiança, evidências e recomendações;
- Salvar em `guardian_analysis` e `guardian_reports`.

Esta versão combina regras explicáveis, reputação local e, quando disponível,
os modelos BERTimbau ativos para texto de e-mail e PDFs. A ausência de um modelo
não interrompe a análise: o motor continua funcionando com regras e reputação.
"""

from __future__ import annotations

import hashlib
import logging
import importlib
from email.utils import parseaddr
import ipaddress
import json
import os
import re
import secrets
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlparse

# Compatível com projetos que usam `modules/db.py` e também com projetos
# que deixam `db.py` diretamente na raiz.
try:  # pragma: no cover
    from modules.db import (  # type: ignore
        get_conn,
        now,
        save_guardian_analysis,
        save_guardian_report,
        save_guardian_link,
        save_log,
    )
except Exception:  # pragma: no cover
    from db import (  # type: ignore
        get_conn,
        now,
        save_guardian_analysis,
        save_guardian_report,
        save_guardian_link,
        save_log,
    )


logger = logging.getLogger(__name__)


def _optional(module, name):
    try:
        return getattr(importlib.import_module(module), name)
    except Exception:
        logger.exception("Integração indisponível: %s.%s", module, name)
        return None


analyze_email_headers = _optional("email_header_analyzer", "analyze_email_headers")
analyze_redirects = _optional("redirect_analyzer", "analyze_redirects")
analyze_typosquatting_domains = _optional("typosquatting_analyzer", "analyze_domains")
explain_score = _optional("score_explainer", "explain_score")
publish_event = _optional("realtime_events", "publish_event")
correlate_email = _optional("campaign_engine", "correlate_email")
create_analysis_run = _optional("analysis_history", "create_analysis_run")
add_step = _optional("analysis_history", "add_step")
finish_analysis_run = _optional("analysis_history", "finish_analysis_run")

# ==========================================================
# CONFIGURAÇÕES
# ==========================================================

GUARDIAN_PUBLIC_BASE_URL = os.getenv("GUARDIAN_PUBLIC_BASE_URL", "https://guardian.ai")
REPORT_PATH_PREFIX = os.getenv("GUARDIAN_REPORT_PATH_PREFIX", "/r")
AUTO_SAVE_EXTRACTED_LINKS = os.getenv("GUARDIAN_AUTO_SAVE_LINKS", "1") == "1"
GUARDIAN_USE_MODELS = os.getenv("GUARDIAN_USE_MODELS", "1") == "1"
GUARDIAN_MODELS_DIR = os.getenv("GUARDIAN_MODELS_DIR", "Models")
GUARDIAN_MODEL_WEIGHT = float(os.getenv("GUARDIAN_MODEL_WEIGHT", "0.85"))
GUARDIAN_MODEL_MIN_CONFIDENCE = float(
    os.getenv("GUARDIAN_MODEL_MIN_CONFIDENCE", "0.60")
)
GUARDIAN_MODEL_MIN_TEXT_CHARS = int(os.getenv("GUARDIAN_MODEL_MIN_TEXT_CHARS", "20"))
GUARDIAN_MODEL_MAX_TEXT_CHARS = int(os.getenv("GUARDIAN_MODEL_MAX_TEXT_CHARS", "20000"))

URL_REGEX = re.compile(
    r"https?://[^\s<>\"]+|www\.[^\s<>\"]+",
    re.IGNORECASE,
)

# Encurtadores comuns usados em campanhas legítimas e maliciosas.
# Não significa golpe sozinho, mas aumenta risco quando combinado com urgência.
SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
    "s.id",
    "lnkd.in",
    "qrco.de",
    "linktr.ee",
}

FREE_EMAIL_DOMAINS = {
    "gmail.com",
    "hotmail.com",
    "outlook.com",
    "live.com",
    "yahoo.com",
    "icloud.com",
    "bol.com.br",
    "uol.com.br",
    "terra.com.br",
    "proton.me",
    "protonmail.com",
}

SUSPICIOUS_TLDS = {
    "zip",
    "mov",
    "click",
    "top",
    "xyz",
    "cyou",
    "icu",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "work",
    "support",
    "rest",
    "country",
}

# Palavras e padrões simples. Não são "verdade absoluta"; servem como evidências.
URGENCY_PATTERNS = [
    r"\burgente\b",
    r"\bimediat[ao]\b",
    r"\bagora\b",
    r"\bhoje\b",
    r"\b24\s*h(?:oras)?\b",
    r"\b48\s*h(?:oras)?\b",
    r"\bultima chance\b",
    r"\búltima chance\b",
    r"\bprazo final\b",
    r"\bnao perca\b",
    r"\bnão perca\b",
    r"\bclique agora\b",
]

THREAT_PATTERNS = [
    r"\bbloquead[ao]\b",
    r"\bsuspens[ao]\b",
    r"\bsuspender\b",
    r"\bcancelad[ao]\b",
    r"\bencerrad[ao]\b",
    r"\bdesativad[ao]\b",
    r"\bperder[aá]\s+acesso\b",
    r"\bconta\s+ser[aá]\s+bloqueada\b",
]

CREDENTIAL_PATTERNS = [
    r"\bsenha\b",
    r"\blogin\b",
    r"\btoken\b",
    r"\bc[oó]digo\s+de\s+seguran[cç]a\b",
    r"\bc[oó]digo\s+de\s+verifica[cç][aã]o\b",
    r"\b2fa\b",
    r"\bduas etapas\b",
    r"\bcpf\b",
    r"\brg\b",
    r"\bdados banc[aá]rios\b",
    r"\bcart[aã]o\b",
]

MONEY_PATTERNS = [
    r"\bpix\b",
    r"\bboleto\b",
    r"\bfatura\b",
    r"\bpagamento\b",
    r"\btransfer[eê]ncia\b",
    r"\bdep[oó]sito\b",
    r"\bregularizar\b",
    r"\bpend[eê]ncia\b",
    r"\bd[ií]vida\b",
    r"\bcobran[cç]a\b",
    r"r\$\s*\d+",
]

REWARD_PATTERNS = [
    r"\bpr[eê]mio\b",
    r"\bsorteio\b",
    r"\bganhou\b",
    r"\bparab[eé]ns\b",
    r"\bresgate\b",
    r"\bbenef[ií]cio\b",
    r"\bbrinde\b",
    r"\boferta exclusiva\b",
]

ACTION_PATTERNS = [
    r"\bclique\b",
    r"\bacessar\b",
    r"\bacesse\b",
    r"\bconfirme\b",
    r"\bvalidar\b",
    r"\bverificar\b",
    r"\batualizar\b",
    r"\bregularize\b",
    r"\bpreencha\b",
]

BRAND_KEYWORDS = {
    "banco",
    "nubank",
    "itau",
    "itaú",
    "bradesco",
    "santander",
    "caixa",
    "bb",
    "banco do brasil",
    "mercado livre",
    "mercadolivre",
    "amazon",
    "netflix",
    "instagram",
    "facebook",
    "whatsapp",
    "correios",
    "gov.br",
    "receita federal",
    "serasa",
    "spotify",
    "paypal",
    "apple",
    "microsoft",
    "google",
}


# ==========================================================
# MODELOS DE DADOS
# ==========================================================


@dataclass
class Evidence:
    type: str
    label: str
    risk: float
    confidence: float
    description: str
    value: Optional[str] = None
    source: str = "rule"
    severity: str = "info"
    score_group: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AnalyzerInput:
    analysis_type: str
    email_id: Optional[int]
    sender: Optional[str]
    subject: Optional[str]
    body: Optional[str]
    links: List[str]
    pdfs: List[Dict[str, Any]]
    images: List[Dict[str, Any]]
    files: List[Dict[str, Any]]
    headers: Optional[Dict[str, Any]] = None
    limitations: Optional[List[str]] = None


# ==========================================================
# UTILITÁRIOS
# ==========================================================


def clamp(value: float, minimum: float, maximum: float) -> float:
    return max(minimum, min(maximum, value))


def clean_text(text: Optional[str]) -> str:
    if not text:
        return ""
    text = text.replace("\x00", " ")
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def normalize_url(url: str) -> Optional[str]:
    if not url:
        return None

    url = url.strip().rstrip(".,);]}>\"'")

    if url.startswith("www."):
        url = "https://" + url

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None

    return url


def normalize_domain(domain: Optional[str]) -> Optional[str]:
    if not domain:
        return None

    domain = str(domain).strip().lower()
    domain = domain.replace("http://", "").replace("https://", "")
    domain = domain.split("/")[0]
    domain = domain.split(":")[0]

    if domain.startswith("www."):
        domain = domain[4:]

    return domain or None


def extract_domain_from_url(url: str) -> Optional[str]:
    normalized = normalize_url(url)
    if not normalized:
        return None
    parsed = urlparse(normalized)
    return normalize_domain(parsed.hostname or parsed.netloc)


def extract_domain_from_email(address: Optional[str]) -> Optional[str]:
    if not address or "@" not in str(address):
        return None
    parsed = parseaddr(str(address))[1]
    return normalize_domain(parsed.rsplit("@", 1)[-1]) if "@" in parsed else None


def extract_links_from_text(text: Optional[str]) -> List[str]:
    if not text:
        return []

    links = []
    for match in URL_REGEX.findall(text):
        normalized = normalize_url(match)
        if normalized and normalized not in links:
            links.append(normalized)

    return links


def domain_tld(domain: Optional[str]) -> Optional[str]:
    if not domain or "." not in domain:
        return None
    return domain.rsplit(".", 1)[-1].lower()


def is_ip_domain(domain: Optional[str]) -> bool:
    if not domain:
        return False
    try:
        ipaddress.ip_address(domain)
        return True
    except Exception:
        return False


def is_private_ip_domain(domain: Optional[str]) -> bool:
    if not domain:
        return False
    try:
        ip = ipaddress.ip_address(domain)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except Exception:
        return False


def sha256_file(path: str) -> Optional[str]:
    if not path:
        return None

    file_path = Path(path)
    if not file_path.exists() or not file_path.is_file():
        return None

    digest = hashlib.sha256()
    try:
        with file_path.open("rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except Exception:
        return None


def count_patterns(text: str, patterns: Sequence[str]) -> int:
    total = 0
    lowered = text.lower()
    for pattern in patterns:
        if re.search(pattern, lowered, flags=re.IGNORECASE):
            total += 1
    return total


def contains_brand_keyword(text: str) -> bool:
    lowered = text.lower()
    return any(keyword in lowered for keyword in BRAND_KEYWORDS)


def add_evidence(
    evidence: List[Evidence],
    *,
    type: str,
    label: str,
    risk: float,
    confidence: float,
    description: str,
    value: Optional[str] = None,
    source: str = "rule",
) -> None:
    if risk >= 2.5:
        severity = "high"
    elif risk >= 1.2:
        severity = "medium"
    elif risk > 0:
        severity = "low"
    else:
        severity = "positive"

    evidence.append(
        Evidence(
            type=type,
            label=label,
            risk=round(float(risk), 3),
            confidence=round(float(confidence), 3),
            description=description,
            value=value,
            source=source,
            severity=severity,
        )
    )


def unique_public_code() -> str:
    # Curto o suficiente para URL amigável, mas difícil de adivinhar.
    return secrets.token_urlsafe(8).replace("-", "").replace("_", "")[:11]


def build_report_url(public_code: str, public_base_url: Optional[str] = None) -> str:
    base = (public_base_url or GUARDIAN_PUBLIC_BASE_URL).rstrip("/")
    prefix = REPORT_PATH_PREFIX.strip("/")
    return f"{base}/{prefix}/{public_code}" if prefix else f"{base}/{public_code}"


# ==========================================================
# BANCO / LOADERS
# ==========================================================


def fetch_one(sql: str, params: Sequence[Any] = ()) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(sql, tuple(params))
    row = cur.fetchone()
    conn.close()
    return dict(row) if row else None


def fetch_all(sql: str, params: Sequence[Any] = ()) -> List[Dict[str, Any]]:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(sql, tuple(params))
    rows = [dict(row) for row in cur.fetchall()]
    conn.close()
    return rows


def execute(sql: str, params: Sequence[Any] = ()) -> None:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(sql, tuple(params))
    conn.commit()
    conn.close()


def load_email_input(email_id: int) -> AnalyzerInput:
    email_row = fetch_one("SELECT * FROM guardian_emails WHERE id = ?", (email_id,))
    if not email_row:
        raise ValueError(f"E-mail não encontrado no banco: {email_id}")

    saved_links = fetch_all(
        "SELECT id, url, domain, created_at FROM guardian_links WHERE email_id = ? ORDER BY id ASC",
        (email_id,),
    )
    pdfs = fetch_all(
        "SELECT * FROM guardian_pdfs WHERE email_id = ? ORDER BY id ASC",
        (email_id,),
    )
    images = fetch_all(
        "SELECT * FROM guardian_images WHERE email_id = ? ORDER BY id ASC",
        (email_id,),
    )
    files = fetch_all(
        "SELECT * FROM guardian_files WHERE email_id = ? ORDER BY id ASC",
        (email_id,),
    )

    links = [row["url"] for row in saved_links if row.get("url")]

    extracted_links = extract_links_from_text(email_row.get("body") or "")
    for link in extracted_links:
        if link not in links:
            links.append(link)
            if AUTO_SAVE_EXTRACTED_LINKS:
                try:
                    save_guardian_link(
                        email_id=email_id,
                        url=link,
                        domain=extract_domain_from_url(link),
                    )
                except Exception:
                    # Não impede análise se o link já existir ou se o banco falhar.
                    pass

    return AnalyzerInput(
        analysis_type="email",
        email_id=email_id,
        sender=email_row.get("sender"),
        subject=email_row.get("subject"),
        body=email_row.get("body"),
        links=links,
        pdfs=pdfs,
        images=images,
        files=files,
    )


def get_reputation_email(email_address: Optional[str]) -> Optional[Dict[str, Any]]:
    if not email_address:
        return None
    return fetch_one(
        "SELECT * FROM reputation_emails WHERE email = ?",
        (email_address.lower().strip(),),
    )


def get_reputation_domain(domain: Optional[str]) -> Optional[Dict[str, Any]]:
    domain = normalize_domain(domain)
    if not domain:
        return None
    return fetch_one("SELECT * FROM reputation_domains WHERE domain = ?", (domain,))


def get_reputation_url(url: Optional[str]) -> Optional[Dict[str, Any]]:
    if not url:
        return None
    return fetch_one("SELECT * FROM reputation_urls WHERE url = ?", (url,))


def get_reputation_file_hash(sha256: Optional[str]) -> Optional[Dict[str, Any]]:
    if not sha256:
        return None
    return fetch_one("SELECT * FROM reputation_file_hashes WHERE sha256 = ?", (sha256,))


def get_reputation_image_hash(sha256: Optional[str]) -> Optional[Dict[str, Any]]:
    if not sha256:
        return None
    return fetch_one(
        "SELECT * FROM reputation_image_hashes WHERE sha256 = ?", (sha256,)
    )


def update_pdf_hash_if_missing(pdf_id: int, sha256: str) -> None:
    execute("UPDATE guardian_pdfs SET sha256 = ? WHERE id = ?", (sha256, pdf_id))


def update_image_hash_if_missing(image_id: int, sha256: str) -> None:
    execute("UPDATE guardian_images SET sha256 = ? WHERE id = ?", (sha256, image_id))


# ==========================================================
# MODELOS BERTIMBAU (OPCIONAIS)
# ==========================================================


def get_active_model_payload(family: str) -> Optional[Dict[str, Any]]:
    path = Path(GUARDIAN_MODELS_DIR) / family / "current.json"
    if not path.exists():
        return None

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None

    if payload.get("enabled", True) is False:
        return None

    version = payload.get("version")
    if not version:
        return None

    model_path = Path(GUARDIAN_MODELS_DIR) / family / str(version)
    if not model_path.exists():
        return None

    payload["resolved_path"] = str(model_path)
    return payload


def predict_with_active_model(family: str, text: str) -> Optional[Dict[str, Any]]:
    if not GUARDIAN_USE_MODELS:
        return None

    cleaned = clean_text(text)
    if len(cleaned) < GUARDIAN_MODEL_MIN_TEXT_CHARS:
        return None
    if len(cleaned) > GUARDIAN_MODEL_MAX_TEXT_CHARS:
        cleaned = cleaned[:GUARDIAN_MODEL_MAX_TEXT_CHARS]

    active = get_active_model_payload(family)
    if not active:
        return None

    # Import tardio: regras continuam funcionando mesmo sem torch/transformers.
    from bertimbau_trainer import predict_text

    result = predict_text(
        text=cleaned,
        family=family,
        models_dir=GUARDIAN_MODELS_DIR,
        version=str(active["version"]),
    )
    result["version"] = str(active["version"])
    return result


def model_result_to_evidence(
    result: Mapping[str, Any],
    *,
    label: str,
    value: Optional[str] = None,
) -> Optional[Evidence]:
    probability = clamp(
        float(
            result["scam_probability"]
            if result.get("scam_probability") is not None
            else 0.5
        ),
        0.0,
        1.0,
    )
    confidence = max(probability, 1.0 - probability)

    if confidence < GUARDIAN_MODEL_MIN_CONFIDENCE:
        return None

    # Distância de 0.5 vira evidência positiva ou protetiva. O peso limitado evita
    # que um modelo inicial, ainda pouco treinado, domine sozinho o veredito.
    signed_strength = (probability - 0.5) * 2.0
    risk = clamp(signed_strength * 3.2 * GUARDIAN_MODEL_WEIGHT, -2.8, 2.8)
    classification = str(result.get("classification") or "unknown")
    version = str(result.get("version") or "-")

    if risk >= 0:
        description = (
            f"O modelo BERTimbau estimou {probability * 100:.1f}% de probabilidade "
            "de o conteúdo estar associado a golpe."
        )
    else:
        description = (
            f"O modelo BERTimbau estimou {(1.0 - probability) * 100:.1f}% de probabilidade "
            "de o conteúdo ser legítimo."
        )

    severity = (
        "high"
        if risk >= 2.5
        else "medium" if risk >= 1.2 else "low" if risk > 0 else "positive"
    )
    return Evidence(
        type="model",
        label=label,
        risk=round(risk, 3),
        confidence=round(confidence, 3),
        description=description,
        value=value,
        source=f"bertimbau:{result.get('family')}:{version}:{classification}",
        severity=severity,
    )


def extract_pdf_text_for_model(pdf: Mapping[str, Any]) -> str:
    extracted = clean_text(str(pdf.get("extracted_text") or ""))
    if extracted:
        return extracted

    file_path = str(pdf.get("file_path") or "")
    if not file_path or not Path(file_path).exists():
        return ""

    try:
        from bertimbau_trainer import extract_text_from_pdf_file

        return extract_text_from_pdf_file(file_path)
    except Exception:
        return ""


def analyze_models(input_data: AnalyzerInput) -> Tuple[List[Evidence], Dict[str, Any]]:
    evidence: List[Evidence] = []
    details: Dict[str, Any] = {
        "enabled": GUARDIAN_USE_MODELS,
        "email_bert": {"status": "not_available"},
        "pdf_bert": {"status": "not_available", "files": []},
    }

    if not GUARDIAN_USE_MODELS:
        details["email_bert"] = {"status": "disabled"}
        details["pdf_bert"] = {"status": "disabled", "files": []}
        return evidence, details

    email_text = clean_text((input_data.subject or "") + "\n" + (input_data.body or ""))
    try:
        result = predict_with_active_model("email_bert", email_text)
        if result:
            item = model_result_to_evidence(
                result,
                label="Classificação do texto pelo BERTimbau",
                value=f"probabilidade de golpe: {float(result['scam_probability']) * 100:.1f}%",
            )
            if item:
                evidence.append(item)
            details["email_bert"] = {"status": "used", **result}
    except Exception as exc:
        logger.exception("Falha na inferência BERTimbau de texto")
        details["email_bert"] = {"status": "error", "error": repr(exc)}

    pdf_results: List[Dict[str, Any]] = []
    for pdf in input_data.pdfs:
        filename = str(pdf.get("filename") or "arquivo.pdf")
        text = extract_pdf_text_for_model(pdf)
        if len(text) < GUARDIAN_MODEL_MIN_TEXT_CHARS:
            pdf_results.append({"filename": filename, "status": "no_text"})
            continue

        try:
            result = predict_with_active_model("pdf_bert", text)
            if not result:
                pdf_results.append({"filename": filename, "status": "not_available"})
                continue

            item = model_result_to_evidence(
                result,
                label=f"Classificação do PDF pelo BERTimbau: {filename}",
                value=f"probabilidade de golpe: {float(result['scam_probability']) * 100:.1f}%",
            )
            if item:
                evidence.append(item)
            pdf_results.append({"filename": filename, "status": "used", **result})
        except Exception as exc:
            logger.exception("Falha na inferência BERTimbau de PDF")
            pdf_results.append(
                {"filename": filename, "status": "error", "error": repr(exc)}
            )

    if pdf_results:
        details["pdf_bert"] = {"status": "processed", "files": pdf_results}

    return evidence, details


# ==========================================================
# REGRAS DE ANÁLISE
# ==========================================================


def analyze_sender(sender: Optional[str], subject: str, body: str) -> List[Evidence]:
    evidence: List[Evidence] = []
    sender_domain = extract_domain_from_email(sender)

    if not sender:
        add_evidence(
            evidence,
            type="sender",
            label="Remetente ausente",
            risk=1.4,
            confidence=0.8,
            description="Não foi possível identificar o endereço do remetente.",
        )
        return evidence

    reputation_email = get_reputation_email(sender)
    if reputation_email:
        label = reputation_email.get("label")
        risk = float(
            reputation_email.get("risk_score")
            if reputation_email.get("risk_score") is not None
            else 0.5
        )
        confidence = float(
            reputation_email.get("confidence")
            if reputation_email.get("confidence") is not None
            else 0.75
        )

        if label == "scam":
            add_evidence(
                evidence,
                type="sender",
                label="Remetente conhecido como golpe",
                risk=4.0,
                confidence=confidence,
                description="O endereço do remetente aparece na base de reputação como malicioso.",
                value=sender,
                source="reputation_emails",
            )
        elif label == "legitimate":
            add_evidence(
                evidence,
                type="sender",
                label="Remetente conhecido como legítimo",
                risk=-1.8,
                confidence=confidence,
                description="O endereço do remetente aparece na base de reputação como legítimo.",
                value=sender,
                source="reputation_emails",
            )
        elif risk:
            add_evidence(
                evidence,
                type="sender",
                label="Reputação do remetente encontrada",
                risk=clamp(risk * 3.0, -2.0, 3.0),
                confidence=confidence,
                description="O endereço do remetente possui reputação local registrada.",
                value=sender,
                source="reputation_emails",
            )

    reputation_domain = get_reputation_domain(sender_domain)
    if reputation_domain:
        label = reputation_domain.get("label")
        confidence = float(
            reputation_domain.get("confidence")
            if reputation_domain.get("confidence") is not None
            else 0.7
        )
        if label == "scam":
            add_evidence(
                evidence,
                type="sender",
                label="Domínio do remetente conhecido como golpe",
                risk=3.5,
                confidence=confidence,
                description="O domínio do remetente aparece na base de reputação como malicioso.",
                value=sender_domain,
                source="reputation_domains",
            )
        elif label == "legitimate":
            add_evidence(
                evidence,
                type="sender",
                label="Domínio do remetente conhecido como legítimo",
                risk=-1.5,
                confidence=confidence,
                description="O domínio do remetente aparece na base de reputação como legítimo.",
                value=sender_domain,
                source="reputation_domains",
            )

    if sender_domain in FREE_EMAIL_DOMAINS and contains_brand_keyword(
        subject + " " + body
    ):
        add_evidence(
            evidence,
            type="sender",
            label="Marca citada por e-mail genérico",
            risk=1.6,
            confidence=0.65,
            description="O conteúdo cita instituições ou marcas, mas o remetente usa domínio de e-mail genérico.",
            value=sender_domain,
        )

    if sender_domain and is_ip_domain(sender_domain):
        add_evidence(
            evidence,
            type="sender",
            label="Remetente baseado em IP",
            risk=2.0,
            confidence=0.75,
            description="O domínio do remetente parece ser um endereço IP, o que é incomum para comunicações legítimas.",
            value=sender_domain,
        )

    return evidence


def analyze_text(subject: str, body: str) -> List[Evidence]:
    evidence: List[Evidence] = []
    full_text = clean_text(f"{subject}\n{body}")

    if not full_text:
        add_evidence(
            evidence,
            type="text",
            label="Sem texto analisável",
            risk=0.6,
            confidence=0.5,
            description="O e-mail não possui corpo de texto claro para análise.",
        )
        return evidence

    urgency_count = count_patterns(full_text, URGENCY_PATTERNS)
    threat_count = count_patterns(full_text, THREAT_PATTERNS)
    credential_count = count_patterns(full_text, CREDENTIAL_PATTERNS)
    money_count = count_patterns(full_text, MONEY_PATTERNS)
    reward_count = count_patterns(full_text, REWARD_PATTERNS)
    action_count = count_patterns(full_text, ACTION_PATTERNS)

    if urgency_count:
        add_evidence(
            evidence,
            type="text",
            label="Linguagem de urgência",
            risk=clamp(0.8 + urgency_count * 0.35, 0.8, 2.0),
            confidence=0.72,
            description="O texto usa termos que pressionam o usuário a agir rapidamente.",
            value=str(urgency_count),
        )

    if threat_count:
        add_evidence(
            evidence,
            type="text",
            label="Ameaça de bloqueio ou perda de acesso",
            risk=clamp(1.1 + threat_count * 0.45, 1.1, 2.4),
            confidence=0.76,
            description="O e-mail menciona bloqueio, suspensão, cancelamento ou perda de acesso.",
            value=str(threat_count),
        )

    if credential_count:
        add_evidence(
            evidence,
            type="text",
            label="Pedido ou menção a dados sensíveis",
            risk=clamp(1.4 + credential_count * 0.45, 1.4, 3.0),
            confidence=0.78,
            description="O conteúdo menciona senha, token, CPF, cartão ou dados bancários.",
            value=str(credential_count),
        )

    if money_count:
        add_evidence(
            evidence,
            type="text",
            label="Cobrança, pagamento ou PIX",
            risk=clamp(0.9 + money_count * 0.35, 0.9, 2.3),
            confidence=0.7,
            description="O texto contém sinais de cobrança, boleto, PIX, dívida ou pagamento.",
            value=str(money_count),
        )

    if reward_count:
        add_evidence(
            evidence,
            type="text",
            label="Promessa de prêmio ou benefício",
            risk=clamp(0.8 + reward_count * 0.35, 0.8, 2.0),
            confidence=0.68,
            description="O texto sugere prêmio, sorteio, benefício, brinde ou resgate.",
            value=str(reward_count),
        )

    if action_count and (
        urgency_count or threat_count or credential_count or money_count
    ):
        add_evidence(
            evidence,
            type="text",
            label="Chamada para ação combinada com pressão",
            risk=1.2,
            confidence=0.7,
            description="O e-mail pede que o usuário clique, confirme, acesse ou atualize dados em um contexto de pressão.",
            value=str(action_count),
        )

    # Muitos links em texto curto costumam ser sinal ruim, mas não isoladamente.
    word_count = len(full_text.split())
    if word_count < 12:
        add_evidence(
            evidence,
            type="text",
            label="Mensagem muito curta",
            risk=0.5,
            confidence=0.45,
            description="O e-mail tem pouco texto, o que reduz a quantidade de contexto disponível para análise.",
            value=str(word_count),
        )

    return evidence


def analyze_links(links: Sequence[str], subject: str, body: str) -> List[Evidence]:
    evidence: List[Evidence] = []

    if not links:
        add_evidence(
            evidence,
            type="link",
            label="Nenhum link encontrado",
            risk=-0.3,
            confidence=0.4,
            description="Não foram encontrados links no corpo do e-mail.",
        )
        return evidence

    if len(links) >= 4:
        add_evidence(
            evidence,
            type="link",
            label="Muitos links no mesmo e-mail",
            risk=1.0,
            confidence=0.55,
            description="O e-mail contém vários links, o que pode indicar redirecionamentos ou tentativa de confundir o usuário.",
            value=str(len(links)),
        )
    else:
        add_evidence(
            evidence,
            type="link",
            label="Link presente no e-mail",
            risk=0.5,
            confidence=0.45,
            description="O e-mail contém pelo menos um link. Links devem ser verificados antes de clicar.",
            value=str(len(links)),
        )

    brand_context = contains_brand_keyword(subject + " " + body)

    for raw_url in links[:20]:
        url = normalize_url(raw_url)
        if not url:
            continue

        parsed = urlparse(url)
        domain = extract_domain_from_url(url)
        tld = domain_tld(domain)

        rep_url = get_reputation_url(url)
        if rep_url:
            label = rep_url.get("label")
            confidence = float(
                rep_url.get("confidence")
                if rep_url.get("confidence") is not None
                else 0.75
            )
            if label == "scam":
                add_evidence(
                    evidence,
                    type="link",
                    label="URL conhecida como golpe",
                    risk=4.5,
                    confidence=confidence,
                    description="A URL aparece na base de reputação como maliciosa.",
                    value=url,
                    source="reputation_urls",
                )
            elif label == "legitimate":
                add_evidence(
                    evidence,
                    type="link",
                    label="URL conhecida como legítima",
                    risk=-2.0,
                    confidence=confidence,
                    description="A URL aparece na base de reputação como legítima.",
                    value=url,
                    source="reputation_urls",
                )

        rep_domain = get_reputation_domain(domain)
        if rep_domain:
            label = rep_domain.get("label")
            confidence = float(
                rep_domain.get("confidence")
                if rep_domain.get("confidence") is not None
                else 0.7
            )
            if label == "scam":
                add_evidence(
                    evidence,
                    type="link",
                    label="Domínio conhecido como golpe",
                    risk=4.0,
                    confidence=confidence,
                    description="O domínio do link aparece na base de reputação como malicioso.",
                    value=domain,
                    source="reputation_domains",
                )
            elif label == "legitimate":
                add_evidence(
                    evidence,
                    type="link",
                    label="Domínio conhecido como legítimo",
                    risk=-1.8,
                    confidence=confidence,
                    description="O domínio do link aparece na base de reputação como legítimo.",
                    value=domain,
                    source="reputation_domains",
                )

        if parsed.scheme == "http":
            add_evidence(
                evidence,
                type="link",
                label="Link sem HTTPS",
                risk=1.2,
                confidence=0.7,
                description="O link usa HTTP em vez de HTTPS.",
                value=url,
            )

        if "@" in parsed.netloc or "@" in parsed.path:
            add_evidence(
                evidence,
                type="link",
                label="URL com caractere @",
                risk=1.8,
                confidence=0.8,
                description="URLs com @ podem esconder o destino real ou confundir o usuário.",
                value=url,
            )

        if domain in SHORTENER_DOMAINS:
            add_evidence(
                evidence,
                type="link",
                label="Encurtador de link",
                risk=1.4,
                confidence=0.72,
                description="O link usa um encurtador, dificultando saber o destino real antes do clique.",
                value=domain,
            )

        if is_ip_domain(domain):
            add_evidence(
                evidence,
                type="link",
                label="Link aponta para endereço IP",
                risk=2.2,
                confidence=0.78,
                description="Links para endereços IP são incomuns em comunicações oficiais.",
                value=domain,
            )
            if is_private_ip_domain(domain):
                add_evidence(
                    evidence,
                    type="link",
                    label="Link aponta para IP privado/local",
                    risk=2.7,
                    confidence=0.85,
                    description="O link aponta para rede local/privada, o que pode indicar tentativa de abuso em ambiente interno.",
                    value=domain,
                )

        if tld in SUSPICIOUS_TLDS:
            add_evidence(
                evidence,
                type="link",
                label="TLD com histórico de abuso",
                risk=1.1,
                confidence=0.55,
                description="O domínio usa uma extensão frequentemente vista em campanhas suspeitas. Isso não prova golpe sozinho.",
                value=domain,
            )

        if domain and domain.count(".") >= 3:
            add_evidence(
                evidence,
                type="link",
                label="Domínio com muitos subdomínios",
                risk=0.9,
                confidence=0.55,
                description="O link usa uma cadeia longa de subdomínios, técnica que pode confundir o usuário.",
                value=domain,
            )

        if len(url) > 160:
            add_evidence(
                evidence,
                type="link",
                label="URL muito longa",
                risk=0.8,
                confidence=0.5,
                description="URLs muito longas podem dificultar a verificação manual do destino.",
                value=url[:160] + "...",
            )

        if domain and brand_context:
            # Heurística simples: quando a mensagem cita marcas, mas o domínio não tem
            # nenhum termo reconhecível e ainda não possui reputação legítima.
            known_legit = rep_domain and rep_domain.get("label") == "legitimate"
            if (
                not known_legit
                and domain not in FREE_EMAIL_DOMAINS
                and not any(k.replace(" ", "") in domain for k in BRAND_KEYWORDS)
            ):
                add_evidence(
                    evidence,
                    type="link",
                    label="Domínio não parece compatível com marca citada",
                    risk=1.3,
                    confidence=0.58,
                    description="O e-mail menciona instituições/marcas, mas o domínio do link não parece obviamente relacionado.",
                    value=domain,
                )

    return evidence


def analyze_pdfs(pdfs: Sequence[Dict[str, Any]], body: str) -> List[Evidence]:
    evidence: List[Evidence] = []

    if not pdfs:
        return evidence

    add_evidence(
        evidence,
        type="pdf",
        label="PDF anexado",
        risk=0.8,
        confidence=0.65,
        description="O e-mail contém PDF anexo. PDFs são comuns em golpes de boleto, cobrança e contrato falso.",
        value=str(len(pdfs)),
    )

    if count_patterns(body, MONEY_PATTERNS) and pdfs:
        add_evidence(
            evidence,
            type="pdf",
            label="PDF em contexto de cobrança/pagamento",
            risk=1.3,
            confidence=0.68,
            description="O e-mail contém PDF e o texto menciona cobrança, boleto, PIX ou pagamento.",
        )

    for pdf in pdfs:
        pdf_id = pdf.get("id")
        filename = pdf.get("filename") or "arquivo.pdf"
        file_path = pdf.get("file_path")
        sha256 = pdf.get("sha256")

        if not sha256 and file_path:
            sha256 = sha256_file(file_path)
            if sha256 and pdf_id:
                try:
                    update_pdf_hash_if_missing(int(pdf_id), sha256)
                except Exception:
                    pass

        if not file_path or not Path(str(file_path)).exists():
            add_evidence(
                evidence,
                type="pdf",
                label="PDF não encontrado no armazenamento",
                risk=0.5,
                confidence=0.5,
                description="O registro do PDF existe no banco, mas o arquivo não foi encontrado no caminho salvo.",
                value=str(filename),
            )
            continue

        rep = get_reputation_file_hash(sha256)
        if rep:
            label = rep.get("label")
            confidence = float(
                rep.get("confidence") if rep.get("confidence") is not None else 0.75
            )
            if label == "scam":
                add_evidence(
                    evidence,
                    type="pdf",
                    label="Hash do PDF conhecido como golpe",
                    risk=4.2,
                    confidence=confidence,
                    description="O hash SHA256 do PDF aparece na base de reputação como malicioso.",
                    value=str(filename),
                    source="reputation_file_hashes",
                )
            elif label == "legitimate":
                add_evidence(
                    evidence,
                    type="pdf",
                    label="Hash do PDF conhecido como legítimo",
                    risk=-1.6,
                    confidence=confidence,
                    description="O hash SHA256 do PDF aparece na base de reputação como legítimo.",
                    value=str(filename),
                    source="reputation_file_hashes",
                )

    return evidence


def analyze_images(images: Sequence[Dict[str, Any]]) -> List[Evidence]:
    evidence: List[Evidence] = []

    if not images:
        return evidence

    add_evidence(
        evidence,
        type="image",
        label="Imagem anexada ou embutida",
        risk=0.4,
        confidence=0.45,
        description="O e-mail contém imagem. Imagens podem ser usadas para esconder texto de filtros simples.",
        value=str(len(images)),
    )

    for image in images:
        image_id = image.get("id")
        filename = image.get("filename") or "imagem"
        file_path = image.get("file_path")
        sha256 = image.get("sha256")

        if not sha256 and file_path:
            sha256 = sha256_file(file_path)
            if sha256 and image_id:
                try:
                    update_image_hash_if_missing(int(image_id), sha256)
                except Exception:
                    pass

        rep = get_reputation_image_hash(sha256)
        if rep:
            label = rep.get("label")
            confidence = float(
                rep.get("confidence") if rep.get("confidence") is not None else 0.7
            )
            if label == "scam":
                add_evidence(
                    evidence,
                    type="image",
                    label="Imagem conhecida como golpe",
                    risk=3.0,
                    confidence=confidence,
                    description="O hash da imagem aparece na base de reputação como malicioso.",
                    value=str(filename),
                    source="reputation_image_hashes",
                )
            elif label == "legitimate":
                add_evidence(
                    evidence,
                    type="image",
                    label="Imagem conhecida como legítima",
                    risk=-1.0,
                    confidence=confidence,
                    description="O hash da imagem aparece na base de reputação como legítimo.",
                    value=str(filename),
                    source="reputation_image_hashes",
                )

    return evidence


# ==========================================================
# GUARDIAN ANTIVIRUS
# ==========================================================


def antivirus_result_to_evidence(
    result: Mapping[str, Any], filename: str
) -> Optional[Evidence]:
    """Resume o resultado do antivírus como uma evidência para análises de e-mail.

    O score completo do arquivo é preservado no relatório técnico; para o score de
    fraude do e-mail usamos uma evidência limitada para o anexo não dominar todas
    as outras dimensões sozinho.
    """
    score = clamp(float(result.get("score") or 0.0), 0.0, 10.0)
    confidence = clamp(float(result.get("confidence") or 0.35), 0.35, 0.99)
    verdict = str(result.get("verdict") or "low_risk")

    if score >= 9.0:
        risk, label = 6.0, "Anexo identificado como malware"
    elif score >= 7.5:
        risk, label = 5.0, "Anexo com alto risco de malware"
    elif score >= 5.0:
        risk, label = 3.8, "Anexo considerado suspeito"
    elif score >= 2.5:
        risk, label = 1.6, "Anexo com sinais de risco"
    else:
        # Ausência de detecção não é prova de segurança; não damos proteção forte.
        return None

    severity = "high" if risk >= 2.5 else "medium"
    return Evidence(
        type="antivirus",
        label=label,
        risk=round(risk, 3),
        confidence=round(confidence, 3),
        description=(
            f"O Guardian Antivirus atribuiu {score:.1f}/10 ao arquivo "
            f"{filename} ({result.get('verdict_label') or verdict})."
        ),
        value=f"{filename} · {score:.1f}/10",
        source="guardian_antivirus",
        severity=severity,
    )


def analyze_antivirus(
    input_data: AnalyzerInput,
) -> Tuple[List[Evidence], Dict[str, Any]]:
    evidence: List[Evidence] = []
    details: Dict[str, Any] = {
        "status": "not_used",
        "provider": "Guardian Antivirus",
        "files": [],
    }

    if not input_data.files:
        return evidence, details

    try:
        from guardian_antivirus_adapter import get_engine

        engine = get_engine()
    except Exception as exc:
        return evidence, {
            "status": "unavailable",
            "provider": "Guardian Antivirus",
            "error": repr(exc),
            "files": [],
        }

    seen = set()
    results: List[Dict[str, Any]] = []
    for item in input_data.files:
        filename = str(item.get("filename") or "arquivo")
        file_path = str(item.get("file_path") or "")
        sha256 = item.get("sha256") or sha256_file(file_path)
        key = sha256 or file_path
        if key and key in seen:
            continue
        if key:
            seen.add(key)

        if not file_path or not Path(file_path).exists():
            results.append(
                {
                    "filename": filename,
                    "status": "file_missing",
                    "score": 0.0,
                    "confidence": 0.35,
                    "sha256": sha256,
                }
            )
            continue

        try:
            result = dict(engine.scan(file_path))
        except Exception as exc:
            result = {
                "filename": filename,
                "status": "error",
                "score": 0.0,
                "confidence": 0.35,
                "errors": [repr(exc)],
            }

        result["filename"] = filename
        result["status"] = (
            "error"
            if result.get("status") in {"error", "unavailable", "file_missing"}
            or result.get("verdict") == "error"
            else "processed"
        )
        result.setdefault(
            "sha256", (result.get("hashes") or {}).get("sha256") or sha256
        )
        results.append(result)

        item_evidence = (
            antivirus_result_to_evidence(result, filename)
            if result["status"] == "processed"
            else None
        )
        if item_evidence:
            evidence.append(item_evidence)

    details = {
        "status": "processed" if results else "not_used",
        "provider": "Guardian Antivirus",
        "files": results,
    }
    return evidence, details


def analyze_guardian_file(
    file_path: str, *, filename: Optional[str] = None
) -> Dict[str, Any]:
    """Analisa um arquivo usando exclusivamente métricas de arquivo.

    Esta função NÃO executa remetente, SPF, DKIM, DMARC ou regras de texto de e-mail.
    É o ponto de entrada correto para /api/analyze/file.
    """
    started = time.perf_counter()
    from guardian_antivirus_adapter import scan_for_guardian

    result = scan_for_guardian(file_path=file_path, filename=filename)
    result["analysis_type"] = "file"
    av_status = (result.get("antivirus") or {}).get("status")
    if (
        result.get("status") in {"error", "unavailable"}
        or result.get("verdict") == "error"
        or av_status in {"error", "unavailable"}
    ):
        result.update(
            classification="inconclusive",
            classification_label="Análise inconclusiva",
            risk_level="unknown",
            analysis_status="inconclusive",
            confidence_score=0.0,
            summary="O antivírus não conseguiu concluir a análise do arquivo.",
            limitations=["Antivírus indisponível ou com erro"],
        )
    else:
        result.setdefault("analysis_status", "completed")
    result.setdefault(
        "classification_label",
        (result.get("antivirus") or {}).get("verdict_label") or "Análise de arquivo",
    )
    score_evidence = []
    for item in result.get("evidence") or []:
        if not isinstance(item, dict):
            continue
        entry = dict(item)
        entry["weighted_delta"] = round(
            float(entry.get("risk") or 0) * float(entry.get("confidence") or 0.5), 3
        )
        score_evidence.append(entry)
    result.setdefault(
        "score_explanation",
        {
            "final_score": result.get("score", result.get("risk_score", 0)),
            "method": "guardian_antivirus",
            "formula": "correlação de hashes, YARA, análise estática e conteúdo de compactados",
            "positive": [
                item for item in score_evidence if item.get("weighted_delta", 0) >= 0
            ],
            "protective": [
                item for item in score_evidence if item.get("weighted_delta", 0) < 0
            ],
            "categories": {"Malware": result.get("score", result.get("risk_score", 0))},
        },
    )
    result["analysis_timing"] = {
        "antivirus": round((time.perf_counter() - started) * 1000.0, 3),
        "total": round((time.perf_counter() - started) * 1000.0, 3),
    }
    return result


# ==========================================================
# SCORE, CLASSIFICAÇÃO E RESUMO
# ==========================================================


def calculate_score(evidence: Sequence[Evidence]) -> Tuple[float, float]:
    positive_risk = sum(
        item.risk * item.confidence for item in evidence if item.risk > 0
    )
    protective = sum(
        abs(item.risk) * item.confidence for item in evidence if item.risk < 0
    )

    raw_score = positive_risk - protective

    # Curva simples para evitar que qualquer pequena evidência vire score extremo.
    risk_score = clamp(raw_score, 0.0, 10.0)

    # Confiança cresce com quantidade e força das evidências, mas não fica 100%.
    weighted_conf = sum(abs(item.risk) * item.confidence for item in evidence)
    evidence_count_bonus = min(len(evidence) * 0.035, 0.25)
    confidence_score = clamp(
        0.35 + min(weighted_conf / 12.0, 0.38) + evidence_count_bonus, 0.35, 0.96
    )

    return round(risk_score, 2), round(confidence_score, 2)


def classify_risk(risk_score: float, analysis_type: str = "email") -> Tuple[str, str]:
    if analysis_type == "link":
        labels = (
            "Alto risco de phishing",
            "Risco moderado de phishing",
            "Baixo risco de phishing",
        )
    elif analysis_type == "text":
        labels = (
            "Conteúdo altamente suspeito",
            "Conteúdo com sinais de alerta",
            "Poucos sinais de fraude",
        )
    else:
        labels = (
            "Grande chance de golpe",
            "Chance média de golpe",
            "Pouca chance de golpe",
        )
    if risk_score >= 7.0:
        return "high_risk", labels[0]
    if risk_score >= 3.5:
        return "medium_risk", labels[1]
    return "low_risk", labels[2]


def build_summary(
    classification: str,
    risk_score: float,
    evidence: Sequence[Evidence],
    analysis_type: str = "email",
) -> str:
    risky = [item for item in evidence if item.risk > 0]
    risky.sort(key=lambda item: item.risk * item.confidence, reverse=True)

    if analysis_type == "link":
        base = {
            "high_risk": "O link apresenta sinais fortes de phishing ou fraude",
            "medium_risk": "O link apresenta alguns sinais de alerta",
            "low_risk": "O link não apresentou sinais fortes de phishing",
        }
    elif analysis_type == "text":
        base = {
            "high_risk": "O conteúdo apresenta sinais fortes de fraude",
            "medium_risk": "O conteúdo apresenta alguns sinais de alerta",
            "low_risk": "O conteúdo não apresentou sinais fortes de fraude",
        }
    else:
        base = {
            "high_risk": "O e-mail apresenta sinais fortes de golpe",
            "medium_risk": "O e-mail apresenta alguns sinais de alerta",
            "low_risk": "O e-mail não apresentou sinais fortes de golpe",
        }
    prefix = base.get(classification, "A análise foi concluída")
    if not risky:
        return prefix + "."
    top_labels = [item.label.lower() for item in risky[:3]]
    if len(top_labels) == 1:
        return f"{prefix}, principalmente por {top_labels[0]}."
    return (
        f"{prefix}, principalmente por "
        + ", ".join(top_labels[:-1])
        + f" e {top_labels[-1]}."
    )


def build_recommendations(classification: str, input_data: AnalyzerInput) -> List[str]:
    analysis_type = input_data.analysis_type or "email"
    if analysis_type == "link":
        items = [
            "Confirme o domínio antes de inserir credenciais ou dados pessoais.",
            "Quando possível, acesse o serviço digitando manualmente o endereço oficial.",
        ]
        if classification != "low_risk":
            items.insert(
                0, "Evite abrir o link até confirmar sua legitimidade por outro canal."
            )
        return items
    if analysis_type == "text":
        items = [
            "Não forneça senhas, códigos ou dados bancários com base apenas na mensagem recebida.",
            "Confirme solicitações urgentes diretamente com a instituição envolvida.",
        ]
        if classification == "high_risk":
            items.insert(
                0, "Não siga instruções do conteúdo antes de confirmar sua origem."
            )
        return items

    recommendations = [
        "Não informe senhas, códigos, CPF, dados bancários ou dados de cartão por links recebidos em e-mail.",
        "Confirme a informação acessando o site oficial digitando o endereço manualmente no navegador.",
    ]
    if input_data.links:
        recommendations.append(
            "Evite clicar nos links do e-mail até confirmar se o domínio é realmente oficial."
        )
    if input_data.pdfs or input_data.files:
        recommendations.append(
            "Antes de abrir anexos, confira a origem e consulte a análise do Guardian Antivirus no relatório web."
        )
    if classification == "high_risk":
        recommendations.insert(
            0,
            "Não clique em links, não abra anexos e não responda este e-mail até verificar com a instituição por canal oficial.",
        )
    elif classification == "medium_risk":
        recommendations.insert(
            0,
            "Trate este e-mail com cautela e verifique os sinais destacados antes de tomar qualquer ação.",
        )
    else:
        recommendations.insert(
            0, "Mesmo com baixo risco, mantenha atenção a links e anexos inesperados."
        )
    return recommendations


def evidence_to_dicts(evidence: Sequence[Evidence]) -> List[Dict[str, Any]]:
    return [item.to_dict() for item in evidence]


# ==========================================================
# API PRINCIPAL
# ==========================================================


def analyze_input(input_data: AnalyzerInput) -> Dict[str, Any]:
    """Seleciona módulos pelos dados presentes e registra disponibilidade antes de ponderar."""
    from guardian_scoring import adaptive_score
    from guardian_ingestion import extract_urls

    analysis_type = (input_data.analysis_type or "email").lower()
    subject, body = clean_text(input_data.subject), clean_text(input_data.body)
    if analysis_type not in {"email", "text", "link", "file"}:
        raise ValueError("Tipo de análise inválido")
    input_data.links = list(
        dict.fromkeys(
            normalize_url(u)
            for u in list(input_data.links) + extract_urls(body) + extract_urls(subject)
            if normalize_url(u)
        )
    )
    started = time.perf_counter()
    timing, steps, evidence = {}, {}, []
    groups = {
        g: {"status": "not_applicable"}
        for g in (
            "bert",
            "text",
            "links",
            "identity",
            "headers",
            "pdf",
            "images",
            "antivirus",
        )
    }
    limitations = list(input_data.limitations or [])

    def run(name, fn, default):
        tick = time.perf_counter()
        try:
            value = fn()
            steps[name] = {"status": "completed"}
            return value
        except Exception:
            logger.exception(
                "Falha na etapa %s; email_id=%s", name, input_data.email_id
            )
            steps[name] = {
                "status": "error",
                "reason": "Não foi possível concluir esta etapa",
            }
            limitations.append("Etapa indisponível: " + name)
            return default
        finally:
            timing[name] = round((time.perf_counter() - tick) * 1000, 3)

    def rules(group, name, fn):
        evidence.extend(run(name, fn, []))
        groups[group] = dict(steps[name])

    full_text = clean_text(subject + " " + body)
    if full_text and analysis_type != "link":
        if len(full_text) >= GUARDIAN_MODEL_MIN_TEXT_CHARS:
            rules("text", "content", lambda: analyze_text(subject, body))
        else:
            groups["text"] = {"status": "unavailable", "reason": "Texto insuficiente"}
            limitations.append("Texto muito curto para uma avaliação confiável")
    if input_data.sender:
        rules(
            "identity",
            "sender",
            lambda: analyze_sender(input_data.sender, subject, body),
        )
    if input_data.links:
        rules("links", "links", lambda: analyze_links(input_data.links, subject, body))
        if len(input_data.links) > 20:
            groups["links"]["status"] = "partial"
            limitations.append("Regras de URL limitadas aos primeiros 20 links")
    if input_data.pdfs:
        rules("pdf", "pdf_rules", lambda: analyze_pdfs(input_data.pdfs, body))
    if input_data.images:
        rules("images", "image_rules", lambda: analyze_images(input_data.images))

    header_details = {"available": False, "findings": []}
    if input_data.headers is not None:
        header_details = input_data.headers
    elif input_data.email_id and analyze_email_headers is not None:
        header_details = run(
            "email_headers",
            lambda: analyze_email_headers(input_data.email_id),
            header_details,
        )
    if header_details.get("available"):
        groups["headers"] = {
            "status": "completed",
            "reason": "Cabeçalhos declarados; autenticação não revalidada",
        }
        for finding in header_details.get("findings", []):
            add_evidence(
                evidence,
                type="email_header",
                label=finding.get("label", "Cabeçalho"),
                risk=float(finding.get("risk", 0)),
                confidence=float(finding.get("confidence", 0.5)),
                description=finding.get("description", ""),
                value=finding.get("value"),
                source="email_header_analyzer",
            )

    redirects = {"available": False, "results": [], "findings": []}
    typos = {"available": False, "matches": [], "findings": []}
    if input_data.links:
        if analyze_redirects is not None:
            redirects = run(
                "redirects", lambda: analyze_redirects(input_data.links), redirects
            )
        if groups["links"]["status"] == "error" and any(
            r.get("completed") for r in redirects.get("results", [])
        ):
            groups["links"]["status"] = "partial"
        if (
            not redirects.get("available")
            or any(not r.get("completed", False) for r in redirects.get("results", []))
            or len(input_data.links) > 10
        ):
            if groups["links"]["status"] == "completed":
                groups["links"]["status"] = "partial"
            limitations.append("Redirecionamentos não verificados integralmente")
        for finding in redirects.get("findings", []):
            add_evidence(
                evidence,
                type="redirect",
                label=finding.get("label", "Redirecionamento"),
                risk=float(finding.get("risk", 0)),
                confidence=float(finding.get("confidence", 0.5)),
                description=finding.get("description", ""),
                value=finding.get("value"),
                source="redirect_analyzer",
            )
    domains = [extract_domain_from_url(u) for u in input_data.links]
    if input_data.sender:
        domains.append(extract_domain_from_email(input_data.sender))
    domains = [d for d in domains if d]
    if domains and analyze_typosquatting_domains is None:
        limitations.append("Verificação de imitação de domínio indisponível")
    if domains and analyze_typosquatting_domains is not None:
        typos = run(
            "typosquatting", lambda: analyze_typosquatting_domains(domains), typos
        )
        if not typos.get("available"):
            limitations.append("Verificação de imitação de domínio indisponível")
        for finding in typos.get("findings", []):
            add_evidence(
                evidence,
                type="typosquatting",
                label=finding.get("label", "Domínio semelhante"),
                risk=float(finding.get("risk", 0)),
                confidence=float(finding.get("confidence", 0.5)),
                description=finding.get("description", ""),
                value=finding.get("value"),
                source="typosquatting_analyzer",
            )
            evidence[-1].score_group = "links" if input_data.links else "identity"

    av = {"status": "not_used", "provider": "Guardian Antivirus", "files": []}
    if input_data.files:
        av_evidence, av = run(
            "antivirus",
            lambda: analyze_antivirus(input_data),
            ([], {"status": "unavailable", "files": []}),
        )
        evidence.extend(av_evidence)
        results = av.get("files", [])
        successes = sum(r.get("status") == "processed" for r in results)
        groups["antivirus"] = {
            "status": (
                "completed"
                if successes == len(input_data.files)
                else "partial" if successes else "unavailable"
            )
        }
        if groups["antivirus"]["status"] != "completed":
            limitations.append("Antivírus não concluiu a análise de todos os anexos")

    models = {
        "enabled": GUARDIAN_USE_MODELS,
        "email_bert": {"status": "not_used"},
        "pdf_bert": {"status": "not_used", "files": []},
    }
    if (full_text and analysis_type != "link") or input_data.pdfs:
        model_evidence, models = run(
            "models", lambda: analyze_models(input_data), ([], models)
        )
        evidence.extend(model_evidence)
        if full_text and analysis_type != "link":
            model = models.get("email_bert") or {}
            groups["bert"] = {
                "status": (
                    "completed"
                    if model.get("status") == "used"
                    and model.get("scam_probability") is not None
                    else "unavailable"
                ),
                "reason": model.get("status"),
            }
            if groups["bert"]["status"] == "unavailable":
                limitations.append(
                    "BERTimbau de texto indisponível ou texto insuficiente"
                )
        if input_data.pdfs:
            pdf_results = (models.get("pdf_bert") or {}).get("files", [])
            if (
                any(x.get("status") == "used" for x in pdf_results)
                and groups["pdf"]["status"] == "error"
            ):
                groups["pdf"]["status"] = "partial"
            if not pdf_results or any(x.get("status") != "used" for x in pdf_results):
                if groups["pdf"]["status"] == "completed":
                    groups["pdf"]["status"] = "partial"
                limitations.append("Modelo de PDF não analisou integralmente os anexos")

    explanation = adaptive_score(evidence, groups, models, av)
    risk_score, confidence = explanation["final_score"], explanation["confidence_score"]
    status = explanation["analysis_status"]
    if limitations and status == "completed":
        status = "partial"
    classification, label = classify_risk(risk_score, analysis_type)
    summary = build_summary(classification, risk_score, evidence, analysis_type)
    if status == "inconclusive":
        classification, label = "inconclusive", "Análise inconclusiva"
        summary = (
            "Não há informações analisadas suficientes para concluir o nível de risco."
        )
    elif status == "partial":
        summary += " A análise foi parcial; consulte as limitações."
    # Model runtime failures stay in server logs, not public paths/tracebacks.
    for model in (
        models.get("email_bert") or {},
        *(models.get("pdf_bert") or {}).get("files", []),
    ):
        model.pop("model_path", None)
        model.pop("error", None)
    timing["total"] = round((time.perf_counter() - started) * 1000, 3)
    return {
        "analysis_type": analysis_type,
        "email_id": input_data.email_id,
        "sender": input_data.sender,
        "subject": input_data.subject,
        "sender_domain": extract_domain_from_email(input_data.sender),
        "classification": classification,
        "classification_label": label,
        "risk_score": risk_score,
        "confidence_score": confidence,
        "confidence_percent": round(confidence * 100),
        "confidence_method": "heuristic_not_calibrated",
        "summary": summary,
        "analysis_status": status,
        "limitations": list(dict.fromkeys(limitations)),
        "coverage": {
            "fraction": explanation["coverage"],
            "groups": groups,
            "steps": steps,
        },
        "effective_weights": explanation["weights"],
        "score_explanation": explanation,
        "evidence": evidence_to_dicts(evidence),
        "recommendations": build_recommendations(classification, input_data),
        "models": models,
        "antivirus": av,
        "email_headers": header_details,
        "redirects": redirects,
        "typosquatting": typos,
        "analysis_timing": timing,
        "links": [
            {"url": u, "domain": extract_domain_from_url(u)} for u in input_data.links
        ],
        "pdfs": [
            {k: v for k, v in p.items() if k not in {"file_path", "extracted_text"}}
            for p in input_data.pdfs
        ],
        "images": [
            {k: v for k, v in p.items() if k != "file_path"} for p in input_data.images
        ],
        "stats": {
            "links_total": len(input_data.links),
            "pdfs_total": len(input_data.pdfs),
            "images_total": len(input_data.images),
            "files_total": len(input_data.files),
            "evidence_total": len(evidence),
        },
    }


def save_analysis_and_report(
    email_id: int,
    analysis: Dict[str, Any],
    *,
    public_base_url: Optional[str] = None,
) -> Dict[str, Any]:
    analysis_id = save_guardian_analysis(
        email_id=email_id,
        risk_score=analysis["risk_score"],
        confidence_score=analysis["confidence_score"],
        classification=analysis["classification"],
        evidence=analysis.get("evidence", []),
    )

    # Correlação de campanhas ocorre depois da análise persistida, para que o risco
    # também faça parte das métricas agregadas da campanha.
    if correlate_email is not None:
        try:
            campaign = correlate_email(email_id, analysis)
            if campaign:
                analysis["campaign"] = {
                    "public_code": campaign.get("public_code"),
                    "name": campaign.get("name"),
                    "status": campaign.get("status"),
                    "emails_total": campaign.get("emails_total"),
                    "target_brand": campaign.get("target_brand"),
                }
        except Exception:
            logger.exception("Falha na correlação; email_id=%s", email_id)
            analysis["campaign_diagnostics"] = {
                "status": "error",
                "reason": "Correlação indisponível",
            }

    else:
        analysis["campaign_diagnostics"] = {
            "status": "unavailable",
            "reason": "Módulo de campanhas indisponível",
        }

    public_code = unique_public_code()
    report_url = build_report_url(public_code, public_base_url=public_base_url)

    title = f"Análise Guardian AI - {analysis['classification_label']}"

    report = {
        **analysis,
        "analysis_id": analysis_id,
        "public_code": public_code,
        "report_url": report_url,
        "title": title,
        "created_at": now(),
    }

    # Em caso raro de colisão de public_code, tenta novamente.
    for _ in range(3):
        try:
            report_id = save_guardian_report(
                email_id=email_id,
                public_code=public_code,
                title=title,
                summary=analysis["summary"],
                report=report,
            )
            report["report_id"] = report_id
            break
        except Exception:
            public_code = unique_public_code()
            report_url = build_report_url(public_code, public_base_url=public_base_url)
            report["public_code"] = public_code
            report["report_url"] = report_url
    else:
        raise RuntimeError("Não foi possível salvar o report público.")

    # Histórico operacional: uma linha por análise e uma linha por etapa medida.
    if create_analysis_run is not None:
        try:
            run_id = create_analysis_run(
                source_type="email",
                email_id=email_id,
                source_id=analysis_id,
                public_code=public_code,
            )
            for step_name, duration_ms in (
                analysis.get("analysis_timing") or {}
            ).items():
                if step_name == "total":
                    continue
                add_step(run_id, step_name, float(duration_ms or 0))
            finish_analysis_run(
                run_id,
                result=analysis,
                public_code=public_code,
                duration_ms=float(
                    (analysis.get("analysis_timing") or {}).get("total") or 0
                ),
            )
            report["analysis_run_id"] = run_id
        except Exception:
            pass

    try:
        save_log(
            email_id,
            "INFO",
            f"Análise gerada: {analysis['classification']} score={analysis['risk_score']}",
        )
    except Exception:
        pass

    return report


def analyze_email_by_id(
    email_id: int,
    *,
    save_result: bool = True,
    public_base_url: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Analisa um e-mail já salvo no banco.

    Uso recomendado no IMAP:
        report = analyze_email_by_id(email_id)
        # enviar report por HTML no próximo passo
    """
    input_data = load_email_input(email_id)
    analysis = analyze_input(input_data)

    if not save_result:
        return analysis

    return save_analysis_and_report(
        email_id=email_id,
        analysis=analysis,
        public_base_url=public_base_url,
    )


def analyze_guardian_email(
    *,
    analysis_type: str = "email",
    email_id: Optional[int] = None,
    sender: Optional[str] = None,
    subject: Optional[str] = None,
    body: Optional[str] = None,
    links: Optional[Sequence[str]] = None,
    pdf_paths: Optional[Sequence[str]] = None,
    image_paths: Optional[Sequence[str]] = None,
    file_paths: Optional[Sequence[str]] = None,
    save_result: bool = True,
    public_base_url: Optional[str] = None,
    headers: Optional[Dict[str, Any]] = None,
    limitations: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    API flexível para o IMAP ou para o site público.

    Se `email_id` for informado, carrega os dados do banco.
    Caso contrário, analisa os dados recebidos diretamente.
    """
    if email_id is not None:
        return analyze_email_by_id(
            email_id=email_id,
            save_result=save_result,
            public_base_url=public_base_url,
        )

    normalized_links = []
    for link in (
        list(links or [])
        + extract_links_from_text(body or "")
        + extract_links_from_text(subject or "")
    ):
        normalized = normalize_url(link)
        if normalized and normalized not in normalized_links:
            normalized_links.append(normalized)

    pdfs = [
        {
            "id": None,
            "filename": Path(path).name,
            "content_type": "application/pdf",
            "file_path": str(path),
            "sha256": sha256_file(str(path)),
            "size_bytes": Path(path).stat().st_size if Path(path).exists() else None,
        }
        for path in (pdf_paths or [])
    ]

    images = [
        {
            "id": None,
            "filename": Path(path).name,
            "content_type": None,
            "file_path": str(path),
            "sha256": sha256_file(str(path)),
            "size_bytes": Path(path).stat().st_size if Path(path).exists() else None,
        }
        for path in (image_paths or [])
    ]

    scan_paths = list(file_paths or [])
    for specialized_path in list(pdf_paths or []) + list(image_paths or []):
        if specialized_path not in scan_paths:
            scan_paths.append(specialized_path)

    files = [
        {
            "id": None,
            "filename": Path(path).name,
            "content_type": None,
            "file_path": str(path),
            "sha256": sha256_file(str(path)),
            "size_bytes": Path(path).stat().st_size if Path(path).exists() else None,
            "source": "direct_analysis",
        }
        for path in scan_paths
    ]

    input_data = AnalyzerInput(
        analysis_type=analysis_type,
        email_id=None,
        sender=sender,
        subject=subject,
        body=body,
        headers=headers,
        limitations=limitations,
        links=normalized_links,
        pdfs=pdfs,
        images=images,
        files=files,
    )

    result = analyze_input(input_data)
    if save_result and analysis_type in {"email", "text"} and (body or subject):
        from guardian_ingestion import register_submission

        submission = register_submission(
            source="direct_" + analysis_type,
            sender=sender or "",
            subject=subject or "",
            body=body or "",
            links=normalized_links,
        )
        result["email_id"] = submission["email_id"]
        result["submission"] = submission
        return save_analysis_and_report(
            submission["email_id"], result, public_base_url=public_base_url
        )
    return result


# ==========================================================
# CLI SIMPLES PARA TESTE
# ==========================================================


def _main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Guardian Analyzer")
    parser.add_argument("--email-id", type=int, help="ID do e-mail em guardian_emails")
    parser.add_argument("--text", help="Texto direto para teste rápido")
    parser.add_argument("--sender", default="teste@example.com")
    parser.add_argument("--subject", default="Teste Guardian")
    parser.add_argument(
        "--no-save", action="store_true", help="Não salvar análise/report no banco"
    )
    args = parser.parse_args()

    if args.email_id:
        result = analyze_email_by_id(args.email_id, save_result=not args.no_save)
    elif args.text:
        result = analyze_guardian_email(
            sender=args.sender,
            subject=args.subject,
            body=args.text,
            save_result=False,
        )
    else:
        parser.error("Use --email-id ou --text")
        return

    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    _main()
