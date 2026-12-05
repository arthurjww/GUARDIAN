import os
import logging
import importlib
import re
import json
import uuid
import time
import hashlib
import sqlite3
import email
from email import policy
from datetime import datetime
from urllib.parse import urlparse
from pathlib import Path

from flask import Blueprint, request, jsonify, current_app
from werkzeug.utils import secure_filename

logger = logging.getLogger(__name__)


def _optional(module, name):
    try:
        return getattr(importlib.import_module(module), name)
    except Exception:
        logger.exception("Integração indisponível: %s.%s", module, name)
        return None


list_public_campaigns = _optional("campaign_engine", "list_public_campaigns")
get_public_campaign = _optional("campaign_engine", "get_public_campaign")
recent_events = _optional("realtime_events", "recent_events")
publish_event = _optional("realtime_events", "publish_event")
create_analysis_run = _optional("analysis_history", "create_analysis_run")
add_step = _optional("analysis_history", "add_step")
finish_analysis_run = _optional("analysis_history", "finish_analysis_run")


api_bp = Blueprint("api", __name__)


ALLOWED_EXTENSIONS = {
    # Documentos e texto
    "pdf",
    "txt",
    "rtf",
    "csv",
    "doc",
    "docx",
    "docm",
    "odt",
    "xls",
    "xlsx",
    "xlsm",
    "xlsb",
    "ods",
    "ppt",
    "pptx",
    "pptm",
    "pps",
    "ppsx",
    "odp",
    # E-mail
    "eml",
    "msg",
    "mbox",
    # Imagens
    "png",
    "jpg",
    "jpeg",
    "webp",
    "gif",
    "bmp",
    "tif",
    "tiff",
    "ico",
    "svg",
    # Web / dados
    "html",
    "htm",
    "xml",
    "json",
    # Compactados / imagens de disco
    "zip",
    "rar",
    "7z",
    "tar",
    "gz",
    "tgz",
    "bz2",
    "xz",
    "cab",
    "iso",
    "img",
    # Executáveis / binários Windows
    "exe",
    "dll",
    "msi",
    "msix",
    "scr",
    "com",
    "sys",
    "drv",
    "cpl",
    # Scripts
    "bat",
    "cmd",
    "ps1",
    "psm1",
    "psd1",
    "vbs",
    "vbe",
    "js",
    "jse",
    "wsf",
    "wsh",
    "hta",
    "sh",
    "bash",
    "py",
    "pyw",
    "pl",
    "php",
    # Java / Android
    "jar",
    "class",
    "apk",
    "aab",
    "dex",
    # Atalhos / configurações / outros
    "lnk",
    "url",
    "reg",
    "bin",
    "dat",
    "tmp",
    "chm",
}


SUSPICIOUS_WORDS = [
    "urgente",
    "bloqueado",
    "bloqueada",
    "senha",
    "pix",
    "prêmio",
    "premio",
    "ganhou",
    "clique",
    "confirme",
    "verifique",
    "atualize",
    "login",
    "banco",
    "cartão",
    "cartao",
    "código",
    "codigo",
    "expira",
    "suspenso",
    "suspensa",
    "regularizar",
    "pagamento",
]


def init_api_database(db_path):
    os.makedirs(os.path.dirname(db_path), exist_ok=True)

    with sqlite3.connect(db_path) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS public_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                code TEXT NOT NULL UNIQUE,
                analysis_type TEXT NOT NULL,
                input_summary TEXT,
                risk_level TEXT NOT NULL,
                score REAL NOT NULL,
                summary TEXT,
                result_json TEXT NOT NULL,
                client_ip TEXT,
                user_agent TEXT,
                created_at TEXT NOT NULL,
                feedback_status TEXT,
                feedback_comment TEXT
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS public_uploads (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_code TEXT NOT NULL,
                original_filename TEXT,
                saved_filename TEXT,
                file_ext TEXT,
                mime_type TEXT,
                size_bytes INTEGER,
                sha256 TEXT,
                storage_path TEXT,
                created_at TEXT NOT NULL
            )
        """)

        conn.commit()


def get_db():
    db_path = current_app.config["GUARDIAN_DB_PATH"]
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def now_iso():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def json_error(message, status=400, error="bad_request"):
    return jsonify({"ok": False, "error": error, "message": message}), status


def generate_report_code():
    return uuid.uuid4().hex[:12]


def allowed_file(filename):
    if "." not in filename:
        return False

    ext = filename.rsplit(".", 1)[1].lower()
    return ext in ALLOWED_EXTENSIONS


def get_extension(filename):
    if "." not in filename:
        return ""

    return filename.rsplit(".", 1)[1].lower()


def sha256_file(path):
    digest = hashlib.sha256()

    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(8192), b""):
            digest.update(chunk)

    return digest.hexdigest()


def safe_summary(value, limit=180):
    value = str(value or "").strip().replace("\n", " ")

    if len(value) > limit:
        return value[:limit] + "..."

    return value


def risk_from_score(score):
    if score >= 7:
        return "high"

    if score >= 3.5:
        return "medium"

    return "low"


def evidence_to_public_text(item):
    if isinstance(item, str):
        return item

    if isinstance(item, dict):
        label = str(item.get("label") or "Evidência").strip()
        description = str(item.get("description") or "").strip()
        value = item.get("value")

        text = f"{label}: {description}" if description else label
        if value not in (None, ""):
            text += f" ({value})"
        return text

    return str(item)


def _sanitize_antivirus_node(node):
    """Remove caminhos locais e normaliza recursivamente o resultado do antivírus."""
    if not isinstance(node, dict):
        return {}
    clean = {
        k: v for k, v in node.items() if k not in {"path", "file_path", "storage_path"}
    }
    clean["children"] = [
        _sanitize_antivirus_node(child)
        for child in (node.get("children") or [])
        if isinstance(child, dict)
    ]
    hashes = clean.get("hashes") or {}
    clean["sha256"] = clean.get("sha256") or hashes.get("sha256")
    return clean


def sanitize_antivirus_details(value):
    if not isinstance(value, dict):
        return {"status": "not_used", "provider": "Guardian Antivirus", "files": []}
    # Resultado direto de /analyze/file.
    if "verdict" in value and "score" in value:
        return {
            "status": "processed",
            "provider": "Guardian Antivirus",
            "files": [_sanitize_antivirus_node(value)],
        }
    files = [
        _sanitize_antivirus_node(item)
        for item in (value.get("files") or [])
        if isinstance(item, dict)
    ]
    return {
        "status": str(value.get("status") or ("processed" if files else "not_used")),
        "provider": "Guardian Antivirus",
        "files": files,
    }


def _walk_antivirus_nodes(node):
    yield node
    for child in node.get("children") or []:
        if isinstance(child, dict):
            yield from _walk_antivirus_nodes(child)


def build_malware_analysis(result):
    """Monta a aba Malware Analysis usando somente o Guardian Antivirus local."""
    technical = result.get("technical") or {}
    av = result.get("antivirus")
    if av is None and isinstance(technical, dict):
        av = technical.get("antivirus")
    av = sanitize_antivirus_details(av)
    files = av.get("files") or []

    malicious = suspicious = clean = errors = 0
    total_nodes = 0
    for root in files:
        for node in _walk_antivirus_nodes(root):
            total_nodes += 1
            score = float(node.get("score") or 0)
            verdict = str(node.get("verdict") or "")
            if verdict == "error":
                errors += 1
            elif score >= 7.5:
                malicious += 1
            elif score >= 2.5:
                suspicious += 1
            else:
                clean += 1

    return {
        "available": bool(files),
        "provider": "Guardian Antivirus",
        "status": av.get("status") or "not_used",
        "pending": False,
        "files_total": len(files),
        "nodes_total": total_nodes,
        "malicious_files": malicious,
        "suspicious_files": suspicious,
        "clean_files": clean,
        "error_files": errors,
        "files": files,
    }


def normalize_result(result, analysis_type, input_summary):
    score = float(result.get("score", result.get("risk_score", 0)))
    score = max(0, min(10, score))

    risk_level = result.get("risk_level")
    if not risk_level:
        classification = str(result.get("classification") or "")
        risk_level = {
            "high_risk": "high",
            "medium_risk": "medium",
            "low_risk": "low",
            "inconclusive": "unknown",
        }.get(classification, risk_from_score(score))

    evidence = [
        evidence_to_public_text(item) for item in (result.get("evidence") or [])
    ]

    technical = dict(result.get("technical") or {})
    if result.get("models") is not None:
        technical["models"] = result.get("models")
    if result.get("antivirus") is not None:
        technical["antivirus"] = sanitize_antivirus_details(result.get("antivirus"))
    elif technical.get("antivirus") is not None:
        technical["antivirus"] = sanitize_antivirus_details(technical.get("antivirus"))
    if result.get("confidence_score") is not None:
        technical["confidence_score"] = result.get("confidence_score")

    malware_analysis = build_malware_analysis(result)

    return {
        "analysis_type": analysis_type,
        "input_summary": input_summary,
        "risk_level": risk_level,
        "score": score,
        "summary": result.get("summary") or "Análise concluída pelo Guardian AI.",
        "evidence": evidence,
        "evidence_details": result.get("evidence") or [],
        "recommendations": result.get("recommendations")
        or default_recommendations(risk_level),
        "technical": technical,
        "malware_analysis": malware_analysis,
        "score_explanation": result.get("score_explanation") or {},
        "analysis_timing": result.get("analysis_timing") or {},
        "email_headers": result.get("email_headers") or {},
        "redirects": result.get("redirects") or {},
        "typosquatting": result.get("typosquatting") or {},
        "campaign": result.get("campaign"),
        "email_id": result.get("email_id"),
        "submission": result.get("submission"),
        "input_format": result.get("input_format"),
        "analysis_status": result.get("analysis_status", "completed"),
        "classification_label": result.get("classification_label"),
        "limitations": result.get("limitations") or [],
        "coverage": result.get("coverage") or {},
        "effective_weights": result.get("effective_weights") or {},
        "confidence_method": result.get(
            "confidence_method", "heuristic_not_calibrated"
        ),
        "campaign_diagnostics": result.get("campaign_diagnostics") or {},
        "links": result.get("links") or [],
        "pdfs": result.get("pdfs") or [],
        "images": result.get("images") or [],
        "stats": result.get("stats") or {},
        "created_at": now_iso(),
    }


def default_recommendations(risk_level):
    if risk_level == "high":
        return [
            "Não clique em links nem baixe anexos.",
            "Não informe senhas, códigos de verificação ou dados bancários.",
            "Acesse o site oficial manualmente pelo navegador.",
            "Considere denunciar ou bloquear o remetente.",
        ]

    if risk_level == "medium":
        return [
            "Verifique o remetente e o domínio antes de interagir.",
            "Evite preencher formulários abertos por links recebidos.",
            "Confirme a informação por um canal oficial.",
        ]

    return [
        "Mesmo com baixo risco, mantenha cautela.",
        "Não compartilhe dados sensíveis sem confirmar a origem.",
        "Prefira acessar serviços digitando o endereço oficial.",
    ]


def save_report(result, analysis_type, input_summary):
    code = generate_report_code()

    normalized = normalize_result(result, analysis_type, input_summary)

    client_ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    user_agent = request.headers.get("User-Agent", "")

    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO public_reports (
                code,
                analysis_type,
                input_summary,
                risk_level,
                score,
                summary,
                result_json,
                client_ip,
                user_agent,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
            (
                code,
                normalized["analysis_type"],
                normalized["input_summary"],
                normalized["risk_level"],
                normalized["score"],
                normalized["summary"],
                json.dumps(normalized, ensure_ascii=False),
                client_ip,
                user_agent,
                normalized["created_at"],
            ),
        )

        conn.commit()

    if create_analysis_run is not None:
        try:
            run_id = create_analysis_run(source_type=analysis_type, public_code=code)
            for step_name, duration_ms in (
                normalized.get("analysis_timing") or {}
            ).items():
                if step_name == "total":
                    continue
                add_step(run_id, step_name, float(duration_ms or 0))
            finish_analysis_run(
                run_id,
                result={
                    "score": normalized.get("score"),
                    "risk_level": normalized.get("risk_level"),
                    "score_explanation": normalized.get("score_explanation"),
                },
                public_code=code,
                duration_ms=float(
                    (normalized.get("analysis_timing") or {}).get("total") or 0
                ),
            )
        except Exception:
            pass

    if publish_event is not None:
        try:
            publish_event(
                "report_generated",
                {
                    "message": "Novo relatório público gerado.",
                    "analysis_type": analysis_type,
                    "risk_score": normalized.get("score"),
                    "classification": normalized.get("risk_level"),
                    "duration_ms": (normalized.get("analysis_timing") or {}).get(
                        "total"
                    ),
                },
                visibility="public",
            )
        except Exception:
            pass

    return code, normalized


def count_suspicious_words(text):
    text_lower = text.lower()
    found = []

    for word in SUSPICIOUS_WORDS:
        if word in text_lower:
            found.append(word)

    return found


def extract_urls(text):
    pattern = r"https?://[^\s<>'\"]+"
    return re.findall(pattern, text or "")


def basic_text_analysis(text):
    found_words = count_suspicious_words(text)
    urls = extract_urls(text)

    score = 1.5

    evidence = []

    if found_words:
        score += min(3.0, len(found_words) * 0.45)
        evidence.append(
            "O texto contém termos comuns em golpes: "
            + ", ".join(sorted(set(found_words))[:8])
        )

    if urls:
        score += min(2.0, len(urls) * 0.55)
        evidence.append(f"Foram encontrados {len(urls)} link(s) no texto.")

    if len(text) < 40:
        score += 0.8
        evidence.append("O texto é muito curto, o que reduz a confiança da análise.")

    if "http://" in text.lower():
        score += 1.0
        evidence.append("Foi encontrado link usando HTTP sem criptografia.")

    if not evidence:
        evidence.append("Nenhum sinal forte de golpe foi encontrado no texto.")

    score = max(0, min(10, score))

    risk_level = risk_from_score(score)

    return {
        "score": score,
        "risk_level": risk_level,
        "summary": "O Guardian analisou o texto em busca de sinais comuns de golpes digitais.",
        "evidence": evidence,
        "recommendations": default_recommendations(risk_level),
        "technical": {
            "text_length": len(text),
            "urls_found": urls,
            "suspicious_words": sorted(set(found_words)),
        },
    }


def basic_link_analysis(url):
    parsed = urlparse(url if "://" in url else "http://" + url)

    domain = parsed.netloc.lower()
    scheme = parsed.scheme.lower()

    score = 1.0
    evidence = []

    if not domain:
        return {
            "score": 6.0,
            "risk_level": "medium",
            "summary": "A URL enviada não parece estar em um formato válido.",
            "evidence": ["Não foi possível identificar corretamente o domínio da URL."],
            "recommendations": default_recommendations("medium"),
            "technical": {"url": url},
        }

    if scheme != "https":
        score += 2.0
        evidence.append("O link não usa HTTPS.")

    if "@" in url:
        score += 2.0
        evidence.append(
            "A URL contém o caractere @, comum em tentativas de mascarar destinos."
        )

    if domain.count("-") >= 2:
        score += 1.0
        evidence.append("O domínio contém muitos hífens.")

    if re.search(r"\\d+\\.\\d+\\.\\d+\\.\\d+", domain):
        score += 2.0
        evidence.append("O link usa endereço IP diretamente em vez de domínio.")

    suspicious_parts = [
        "login",
        "verify",
        "secure",
        "account",
        "update",
        "pix",
        "premio",
        "prize",
    ]

    found_parts = [part for part in suspicious_parts if part in url.lower()]

    if found_parts:
        score += min(2.0, len(found_parts) * 0.5)
        evidence.append(
            "A URL contém termos frequentemente usados em golpes: "
            + ", ".join(found_parts)
        )

    if len(domain) > 45:
        score += 1.0
        evidence.append("O domínio é muito longo.")

    if not evidence:
        evidence.append(
            "Nenhum sinal forte foi identificado na estrutura básica da URL."
        )

    score = max(0, min(10, score))
    risk_level = risk_from_score(score)

    return {
        "score": score,
        "risk_level": risk_level,
        "summary": "O Guardian analisou a estrutura básica da URL e seus sinais de risco.",
        "evidence": evidence,
        "recommendations": default_recommendations(risk_level),
        "technical": {
            "url": url,
            "scheme": scheme,
            "domain": domain,
            "path": parsed.path,
            "query": parsed.query,
        },
    }


def basic_email_analysis(sender, subject, body):
    combined = f"{sender}\\n{subject}\\n{body}"
    result = basic_text_analysis(combined)

    evidence = result["evidence"]
    score = result["score"]

    if sender and "@" not in sender:
        score += 1.0
        evidence.append("O remetente informado não parece conter um e-mail válido.")

    if subject:
        subject_lower = subject.lower()

        if any(
            word in subject_lower
            for word in ["urgente", "bloqueado", "confirme", "senha"]
        ):
            score += 1.0
            evidence.append("O assunto contém linguagem de urgência ou pressão.")

    urls = extract_urls(body)

    if len(urls) >= 3:
        score += 1.0
        evidence.append(
            "O e-mail contém vários links, o que pode indicar tentativa de redirecionamento."
        )

    score = max(0, min(10, score))
    risk_level = risk_from_score(score)

    result["score"] = score
    result["risk_level"] = risk_level
    result["summary"] = (
        "O Guardian analisou remetente, assunto, corpo e links do e-mail."
    )
    result["recommendations"] = default_recommendations(risk_level)
    result["technical"]["sender"] = sender
    result["technical"]["subject"] = subject
    result["technical"]["urls_found"] = urls

    return result


def basic_file_analysis(filename, file_ext, size_bytes, sha256_hash):
    return {
        "analysis_type": "file",
        "score": 0.0,
        "risk_score": 0.0,
        "risk_level": "low",
        "classification": "low_risk",
        "summary": "O arquivo foi recebido, mas o Guardian Antivirus não pôde concluir a análise.",
        "evidence": [
            {
                "type": "file",
                "label": "Análise antivírus indisponível",
                "risk": 0.0,
                "confidence": 0.35,
                "description": "Nenhuma pontuação artificial foi adicionada pela extensão ou pelo tamanho do arquivo.",
                "value": filename,
                "source": "api_fallback",
                "severity": "info",
            }
        ],
        "recommendations": [
            "Não execute o arquivo até que a análise antivírus esteja disponível."
        ],
        "technical": {
            "filename": filename,
            "extension": file_ext,
            "size_bytes": size_bytes,
            "sha256": sha256_hash,
        },
        "antivirus": {
            "status": "unavailable",
            "provider": "Guardian Antivirus",
            "files": [],
        },
    }


def run_guardian_analysis(**kwargs):
    from guardian_submission_service import analyze_submission

    return analyze_submission(**kwargs)


def extract_eml_payload(path):
    raw = Path(path).read_bytes()
    msg = email.message_from_bytes(raw, policy=policy.default)

    sender = str(msg.get("Reply-To") or msg.get("From") or "")
    subject = str(msg.get("Subject") or "")
    texts = []

    for part in msg.walk() if msg.is_multipart() else [msg]:
        if part.get_content_disposition() == "attachment":
            continue
        if part.get_content_type() not in ("text/plain", "text/html"):
            continue
        try:
            value = part.get_content()
        except Exception:
            payload = part.get_payload(decode=True) or b""
            value = payload.decode(
                part.get_content_charset() or "utf-8", errors="ignore"
            )
        if part.get_content_type() == "text/html":
            value = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", value)
            value = re.sub(r"(?s)<[^>]+>", " ", value)
        if str(value).strip():
            texts.append(str(value))

    body = "\n\n".join(texts).strip()
    return sender, subject, body


@api_bp.route("/health", methods=["GET"])
def health():
    return jsonify(
        {"ok": True, "service": "guardian-api", "status": "online", "time": now_iso()}
    )


@api_bp.route("/analyze/text", methods=["POST"])
def analyze_text():
    data = request.get_json(silent=True) or {}
    text = str(data.get("text", "")).strip()

    if not text:
        return json_error("Texto não informado.")

    try:
        result = run_guardian_analysis(analysis_type="text", body=text)
    except Exception:
        logger.exception("Falha na análise pública de text")
        return json_error(
            "A análise não pôde ser concluída. Tente novamente.",
            503,
            "analysis_unavailable",
        )

    code, report = save_report(
        result=result, analysis_type="text", input_summary=safe_summary(text)
    )

    return jsonify(
        {
            "ok": True,
            "report_code": code,
            "risk_level": report["risk_level"],
            "score": report["score"],
            "message": "Análise de texto concluída.",
        }
    )


@api_bp.route("/analyze/link", methods=["POST"])
def analyze_link():
    data = request.get_json(silent=True) or {}
    url = str(data.get("url", "")).strip()

    if not url:
        return json_error("URL não informada.")

    try:
        result = run_guardian_analysis(analysis_type="link", body=url, links=[url])
    except Exception:
        logger.exception("Falha na análise pública de link")
        return json_error(
            "A análise não pôde ser concluída. Tente novamente.",
            503,
            "analysis_unavailable",
        )

    code, report = save_report(
        result=result, analysis_type="link", input_summary=safe_summary(url)
    )

    return jsonify(
        {
            "ok": True,
            "report_code": code,
            "risk_level": report["risk_level"],
            "score": report["score"],
            "message": "Análise de link concluída.",
        }
    )


@api_bp.route("/analyze/email", methods=["POST"])
def analyze_email():
    data = request.get_json(silent=True) or {}

    sender = str(data.get("sender", "")).strip()
    subject = str(data.get("subject", "")).strip()
    body = str(data.get("body", "")).strip()

    if not body:
        return json_error("Corpo do e-mail não informado.")

    try:
        result = run_guardian_analysis(
            analysis_type="email", sender=sender, subject=subject, body=body
        )
    except Exception:
        logger.exception("Falha na análise pública de email")
        return json_error(
            "A análise não pôde ser concluída. Tente novamente.",
            503,
            "analysis_unavailable",
        )

    input_summary = safe_summary(subject or body)

    code, report = save_report(
        result=result, analysis_type="email", input_summary=input_summary
    )

    return jsonify(
        {
            "ok": True,
            "report_code": code,
            "risk_level": report["risk_level"],
            "score": report["score"],
            "message": "Análise de e-mail concluída.",
        }
    )


@api_bp.route("/analyze/file", methods=["POST"])
def analyze_file():
    if "file" not in request.files:
        return json_error("Arquivo não enviado.")
    uploaded_file = request.files["file"]
    if not uploaded_file.filename:
        return json_error("Nome do arquivo inválido.")
    if not allowed_file(uploaded_file.filename):
        return json_error("Extensão de arquivo não permitida.")

    original_filename = uploaded_file.filename
    safe_name = secure_filename(original_filename)
    file_ext = get_extension(safe_name)
    unique_name = f"{uuid.uuid4().hex}_{safe_name}"
    upload_folder = current_app.config["UPLOAD_FOLDER"]
    os.makedirs(upload_folder, exist_ok=True)
    storage_path = os.path.join(upload_folder, unique_name)
    uploaded_file.save(storage_path)

    size_bytes = os.path.getsize(storage_path)
    sha256_hash = sha256_file(storage_path)
    try:
        if file_ext == "eml":
            from guardian_submission_service import analyze_eml_upload

            result = analyze_eml_upload(
                storage_path, os.path.join(upload_folder, "attachments")
            )
        elif file_ext == "pdf":
            result = run_guardian_analysis(
                analysis_type="file",
                pdf_paths=[storage_path],
                file_paths=[storage_path],
            )
        else:
            from guardian_analyzer import analyze_guardian_file

            result = analyze_guardian_file(storage_path, filename=original_filename)
    except ValueError:
        logger.exception("Arquivo de e-mail inválido")
        return json_error(
            "Não foi possível interpretar o arquivo enviado.", 400, "invalid_file"
        )
    except Exception:
        logger.exception("Falha na análise pública de arquivo")
        return json_error(
            "A análise de arquivo não pôde ser concluída.", 503, "analysis_unavailable"
        )

    code, report = save_report(
        result=result,
        analysis_type="file",
        input_summary=safe_summary(original_filename),
    )
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO public_uploads (
                report_code, original_filename, saved_filename, file_ext, mime_type,
                size_bytes, sha256, storage_path, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
            (
                code,
                original_filename,
                unique_name,
                file_ext,
                uploaded_file.mimetype,
                size_bytes,
                sha256_hash,
                storage_path,
                now_iso(),
            ),
        )
        conn.commit()

    return jsonify(
        {
            "ok": True,
            "report_code": code,
            "risk_level": report["risk_level"],
            "score": report["score"],
            "message": "Análise de arquivo concluída.",
        }
    )


@api_bp.route("/reports/<code>", methods=["GET"])
def get_report(code):
    with get_db() as conn:
        row = conn.execute(
            "SELECT result_json FROM public_reports WHERE code = ? LIMIT 1", (code,)
        ).fetchone()
        if row:
            result = json.loads(row["result_json"])
        else:
            email_row = conn.execute(
                "SELECT report_json FROM guardian_reports WHERE public_code = ? LIMIT 1",
                (code,),
            ).fetchone()
            if not email_row:
                return json_error(
                    "Relatório não encontrado.", status=404, error="report_not_found"
                )
            raw = json.loads(email_row["report_json"])
            result = normalize_result(
                raw,
                analysis_type="email",
                input_summary=safe_summary(
                    raw.get("subject") or raw.get("sender") or "E-mail analisado"
                ),
            )
    if result.get("email_id"):
        try:
            from campaign_engine import campaign_for_email

            result["campaign"] = campaign_for_email(result["email_id"])
        except Exception:
            logger.exception("Não foi possível atualizar campanha do relatório")
    return jsonify({"ok": True, "report": result})


@api_bp.route("/reports/<code>/feedback", methods=["POST"])
def report_feedback(code):
    data = request.get_json(silent=True) or {}

    status = str(data.get("status", "")).strip().lower()
    comment = str(data.get("comment", "")).strip()

    if status not in {"correct", "incorrect", "unsure"}:
        return json_error("Feedback inválido.")

    with get_db() as conn:
        row = conn.execute(
            """
            SELECT id
            FROM public_reports
            WHERE code = ?
            LIMIT 1
        """,
            (code,),
        ).fetchone()

        if not row:
            return json_error(
                "Relatório não encontrado.", status=404, error="report_not_found"
            )

        conn.execute(
            """
            UPDATE public_reports
            SET feedback_status = ?, feedback_comment = ?
            WHERE code = ?
        """,
            (status, comment, code),
        )

        conn.commit()

    return jsonify({"ok": True, "message": "Feedback registrado com sucesso."})


@api_bp.route("/campaigns", methods=["GET"])
def campaigns_public_api():
    if list_public_campaigns is None:
        return json_error(
            "Correlação de campanhas indisponível.", 503, "campaigns_unavailable"
        )
    try:
        limit = max(1, min(100, int(request.args.get("limit", 50))))
    except Exception:
        limit = 50
    return jsonify({"ok": True, "campaigns": list_public_campaigns(limit=limit)})


@api_bp.route("/campaigns/<code>", methods=["GET"])
def campaign_public_api(code):
    if get_public_campaign is None:
        return json_error("Campanha não encontrada.", 404, "not_found")
    campaign = get_public_campaign(code)
    if not campaign:
        return json_error("Campanha não encontrada.", 404, "not_found")
    return jsonify({"ok": True, "campaign": campaign})


@api_bp.route("/events/recent", methods=["GET"])
def recent_public_events_api():
    if recent_events is None:
        return jsonify({"ok": True, "events": []})
    try:
        limit = max(1, min(100, int(request.args.get("limit", 30))))
    except Exception:
        limit = 30
    return jsonify({"ok": True, "events": recent_events("public", limit=limit)})


@api_bp.route("/stats", methods=["GET"])
def public_stats():
    with get_db() as conn:
        total_reports = conn.execute("""
            SELECT COUNT(*) AS total
            FROM public_reports
        """).fetchone()["total"]

        high_risk = conn.execute("""
            SELECT COUNT(*) AS total
            FROM public_reports
            WHERE risk_level = 'high'
        """).fetchone()["total"]

        medium_risk = conn.execute("""
            SELECT COUNT(*) AS total
            FROM public_reports
            WHERE risk_level = 'medium'
        """).fetchone()["total"]

        low_risk = conn.execute("""
            SELECT COUNT(*) AS total
            FROM public_reports
            WHERE risk_level = 'low'
        """).fetchone()["total"]

    return jsonify(
        {
            "ok": True,
            "stats": {
                "total_reports": total_reports,
                "high_risk": high_risk,
                "medium_risk": medium_risk,
                "low_risk": low_risk,
            },
        }
    )
