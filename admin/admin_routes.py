"""
GUARDIAN AI - Admin Routes
==========================

Painel administrativo completo do Guardian.

Inclui:
- autenticação por hash com .env como fonte de verdade;
- sessão administrativa server-side com token opaco;
- MFA/TOTP opcional;
- CSRF;
- auditoria e lockout;
- dashboard e monitoramento;
- Data Explorer;
- histórico e performance das análises;
- Campaign Intelligence;
- Guardian Live;
- treinamento/review/datasets;
- crawler e reputação;
- gestão de modelos BERTimbau;
- documentos e logs.

Estrutura esperada no VPS:
    /home/guardian/GUARDIAN/
        admin/
        modules/
        templates/
        static/
        storage/
        docs/
        Models/
        guardian.db
        .env

Este módulo é carregado por admin/admin_app.py.
"""

import os
import re
import ssl
import json
import socket
import hashlib
import ipaddress
import traceback
import shutil
import subprocess
import sys
import threading
import email
import sqlite3
import secrets
from pathlib import Path
from html import escape
from datetime import datetime, timedelta
from urllib.parse import urlparse, urljoin
from functools import wraps
from email.header import decode_header
from email import policy

import requests

from werkzeug.security import check_password_hash, generate_password_hash

from .admin_security import (
    verify_admin_credentials,
    totp_enabled,
    validate_csrf_request,
    csrf_token,
)
from analysis_history import list_analysis_runs, get_analysis_run
from campaign_engine import MIN_EMAILS as CAMPAIGN_MIN_EMAILS
from realtime_events import recent_events
from guardian_db_extensions import init_intelligence_tables

try:
    from bs4 import BeautifulSoup
except Exception:
    BeautifulSoup = None

from flask import (
    Blueprint,
    current_app,
    g,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    send_file,
)

from db import (
    get_conn,
    now,
    create_training_sample,
    save_training_email,
    save_training_text,
    save_training_link,
    save_training_domain,
    save_training_pdf,
    save_training_image,
    save_training_website_scan,
    update_training_website_scan_total,
    save_training_website_page,
    save_training_website_directory,
    upsert_reputation_domain,
    upsert_reputation_url,
    upsert_reputation_image_hash,
)


admin_bp = Blueprint("admin", __name__, url_prefix="/admin")

# ==========================================================
# PATHS / CONFIGURAÇÃO
# ==========================================================

ADMIN_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = Path(
    os.getenv("GUARDIAN_PROJECT_ROOT", str(ADMIN_ROOT.parent))
).expanduser().resolve()
MODULES_ROOT = PROJECT_ROOT / "modules"

APP_NAME = os.getenv("GUARDIAN_APP_NAME", "Guardian AI")
APP_VERSION = os.getenv("GUARDIAN_APP_VERSION", "0.2")

UPLOAD_DIR = str(
    Path(
        os.getenv(
            "GUARDIAN_TRAINING_UPLOAD_DIR",
            str(PROJECT_ROOT / "storage" / "training_uploads"),
        )
    ).expanduser().resolve()
)
RAW_EMAIL_DIR = os.path.join(UPLOAD_DIR, "emails")
PDF_DIR = os.path.join(UPLOAD_DIR, "pdfs")
IMAGE_DIR = os.path.join(UPLOAD_DIR, "images")

DEFAULT_HEADERS = {
    "User-Agent": f"{APP_NAME}/{APP_VERSION} Admin Security Analyzer"
}

URL_REGEX = re.compile(
    r"https?://[^\s<>\"]+|www\.[^\s<>\"]+",
    re.IGNORECASE,
)

PRIVATE_CRAWL_ALLOWED = os.getenv("GUARDIAN_ALLOW_PRIVATE_CRAWL", "0") == "1"

MODELS_DIR = os.getenv(
    "GUARDIAN_MODELS_DIR",
    str(PROJECT_ROOT / "Models"),
)
GUARDIAN_DB_PATH = os.getenv(
    "GUARDIAN_DB_PATH",
    str(PROJECT_ROOT / "guardian.db"),
)
BERTIMBAU_TRAINER_PATH = os.getenv(
    "GUARDIAN_BERTIMBAU_TRAINER",
    str(ADMIN_ROOT / "bertimbau_trainer.py"),
)
MODEL_EXPORT_DIR = os.getenv(
    "GUARDIAN_MODEL_EXPORT_DIR",
    str(PROJECT_ROOT / "storage" / "model_exports"),
)
MODEL_TRAINING_LOG_DIR = os.getenv(
    "GUARDIAN_MODEL_TRAINING_LOG_DIR",
    str(PROJECT_ROOT / "storage" / "model_training_logs"),
)


def configured_admin_user() -> str:
    """Retorna dinamicamente o usuário configurado no .env."""
    return os.getenv("GUARDIAN_ADMIN_USER", "admin").strip() or "admin"


# Cookie opaco usado exclusivamente para autenticação administrativa.
#
# A sessão Flask continua existindo para CSRF/flash, mas o acesso ao
# painel não depende mais de session["admin_logged"] sobreviver ao
# redirect. Isso elimina o problema observado em que o cookie Flask
# voltava contendo apenas _guardian_admin_csrf.
ADMIN_AUTH_COOKIE_NAME = os.getenv(
    "GUARDIAN_ADMIN_AUTH_COOKIE_NAME",
    "guardian_admin_auth",
).strip() or "guardian_admin_auth"

try:
    ADMIN_AUTH_TTL_MINUTES = max(
        5,
        int(os.getenv("GUARDIAN_ADMIN_SESSION_MINUTES", "30")),
    )
except (TypeError, ValueError):
    ADMIN_AUTH_TTL_MINUTES = 30


def _auth_now() -> datetime:
    return datetime.utcnow()


def _auth_datetime_text(value: datetime) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S")


def _parse_auth_datetime(value):
    if not value:
        return None

    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is not None:
            parsed = parsed.replace(tzinfo=None)
        return parsed
    except (TypeError, ValueError):
        return None


def _auth_token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _admin_auth_cookie_secure() -> bool:
    # Usa exatamente a configuração efetiva do Flask.
    return bool(current_app.config.get("SESSION_COOKIE_SECURE", False))


def _admin_auth_cookie_domain():
    return current_app.config.get("SESSION_COOKIE_DOMAIN")


def _create_admin_auth_session(username: str) -> str:
    """
    Cria uma sessão administrativa server-side.

    O navegador recebe apenas um token aleatório. O banco armazena somente
    SHA-256(token), portanto o token original não fica persistido.
    """
    ensure_admin_tables()

    raw_token = secrets.token_urlsafe(48)
    token_hash = _auth_token_hash(raw_token)

    created_at = _auth_now()
    expires_at = created_at + timedelta(
        minutes=ADMIN_AUTH_TTL_MINUTES
    )

    ip_address = request.headers.get(
        "X-Forwarded-For",
        request.remote_addr or "",
    ).split(",", 1)[0].strip()

    user_agent = request.headers.get(
        "User-Agent",
        "",
    )[:500]

    conn = get_conn()
    cur = conn.cursor()

    # Limpeza oportunista de sessões expiradas/revogadas antigas.
    cur.execute("""
        DELETE FROM admin_auth_sessions
        WHERE
            datetime(expires_at) < datetime(?)
            OR (
                revoked_at IS NOT NULL
                AND datetime(revoked_at) < datetime(?)
            )
    """, (
        _auth_datetime_text(created_at),
        _auth_datetime_text(
            created_at - timedelta(days=7)
        ),
    ))

    cur.execute("""
        INSERT INTO admin_auth_sessions (
            token_hash,
            username,
            ip_address,
            user_agent,
            created_at,
            last_seen_at,
            expires_at,
            revoked_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
    """, (
        token_hash,
        username,
        ip_address,
        user_agent,
        _auth_datetime_text(created_at),
        _auth_datetime_text(created_at),
        _auth_datetime_text(expires_at),
    ))

    conn.commit()
    conn.close()

    return raw_token


def _get_admin_auth_identity():
    """
    Valida guardian_admin_auth e retorna o usuário autenticado.

    Não depende do conteúdo da sessão Flask.
    """
    raw_token = request.cookies.get(
        ADMIN_AUTH_COOKIE_NAME,
        "",
    )

    if not raw_token:
        return None

    token_hash = _auth_token_hash(raw_token)

    conn = get_conn()
    cur = conn.cursor()

    cur.execute("""
        SELECT
            id,
            username,
            expires_at,
            revoked_at
        FROM admin_auth_sessions
        WHERE token_hash = ?
        LIMIT 1
    """, (
        token_hash,
    ))

    row = cur.fetchone()

    if not row:
        conn.close()
        return None

    if row["revoked_at"]:
        conn.close()
        return None

    expires_at = _parse_auth_datetime(
        row["expires_at"]
    )

    if expires_at is None or expires_at <= _auth_now():
        cur.execute("""
            UPDATE admin_auth_sessions
            SET revoked_at = ?
            WHERE id = ?
        """, (
            _auth_datetime_text(_auth_now()),
            row["id"],
        ))
        conn.commit()
        conn.close()
        return None

    cur.execute("""
        UPDATE admin_auth_sessions
        SET last_seen_at = ?
        WHERE id = ?
    """, (
        _auth_datetime_text(_auth_now()),
        row["id"],
    ))

    conn.commit()
    conn.close()

    return str(row["username"])


def _revoke_admin_auth_session() -> None:
    raw_token = request.cookies.get(
        ADMIN_AUTH_COOKIE_NAME,
        "",
    )

    if not raw_token:
        return

    token_hash = _auth_token_hash(raw_token)

    conn = get_conn()
    cur = conn.cursor()

    cur.execute("""
        UPDATE admin_auth_sessions
        SET revoked_at = ?
        WHERE token_hash = ?
          AND revoked_at IS NULL
    """, (
        _auth_datetime_text(_auth_now()),
        token_hash,
    ))

    conn.commit()
    conn.close()


def _set_admin_auth_cookie(response, token: str):
    response.set_cookie(
        ADMIN_AUTH_COOKIE_NAME,
        token,
        max_age=ADMIN_AUTH_TTL_MINUTES * 60,
        httponly=True,
        secure=_admin_auth_cookie_secure(),
        samesite="Strict",
        path="/admin",
        domain=_admin_auth_cookie_domain(),
    )
    return response


def _delete_admin_auth_cookie(response):
    response.delete_cookie(
        ADMIN_AUTH_COOKIE_NAME,
        path="/admin",
        domain=_admin_auth_cookie_domain(),
    )
    return response


MODEL_FAMILIES = {
    "email_bert": {
        "label": "BERTimbau - Corpo de texto",
        "description": "Classifica corpo de e-mail, SMS, mensagens e textos colados.",
        "train_command": "train-email",
    },
    "pdf_bert": {
        "label": "BERTimbau - PDF",
        "description": "Classifica texto extraído de PDFs, como boletos, contratos e comunicados.",
        "train_command": "train-pdf",
    },
}


# ==========================================================
# BASE
# ==========================================================

_POST_FORM_RE = re.compile(
    r'(<form\b[^>]*\bmethod=["\']post["\'][^>]*>)',
    re.IGNORECASE,
)


def _inject_csrf_into_post_forms(html: str) -> str:
    """
    Injeta o token CSRF nos formulários HTML gerados dinamicamente pelo admin.
    Isso mantém as páginas funcionais mesmo com JavaScript desativado.
    """
    if not html:
        return html

    token = escape(str(csrf_token()), quote=True)
    hidden = f'<input type="hidden" name="csrf_token" value="{token}">'

    return _POST_FORM_RE.sub(
        lambda match: match.group(1) + hidden,
        html,
    )


def render_admin(
    title="Guardian Admin",
    active=None,
    page_title=None,
    page_subtitle=None,
    breadcrumbs=None,
    actions=None,
    page_html="",
    page_css="",
    page_js="",
    **kwargs,
):
    ensure_admin_tables()

    return render_template(
        "admin/base.html",
        app_name=APP_NAME,
        app_version=APP_VERSION,
        title=title,
        active=active,
        page_title=page_title or title,
        page_subtitle=page_subtitle or "Painel administrativo do Guardian AI.",
        breadcrumbs=breadcrumbs or [],
        actions=actions or [],
        page_html=_inject_csrf_into_post_forms(page_html),
        page_css=page_css,
        page_js=page_js,
        **kwargs,
    )


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        username = _get_admin_auth_identity()

        if not username:
            # Não usamos session.clear() aqui. O CSRF da página de login
            # pode continuar válido e nenhum estado é destruído por um
            # simples redirect de autenticação.
            return redirect(
                url_for(
                    "admin.login",
                    next=request.path,
                )
            )

        # Disponível para rotas que desejem identificar o administrador.
        g.admin_user = username

        # Mantemos estas chaves apenas por compatibilidade com páginas
        # antigas. A autorização real é feita pelo cookie server-side.
        session["admin_logged"] = True
        session["admin_user"] = username
        session["admin_last_activity"] = int(
            datetime.now().timestamp()
        )
        session.permanent = True
        session.modified = True

        return fn(*args, **kwargs)

    return wrapper


def h(value):
    if value is None:
        return ""
    return escape(str(value))


def safe_filename(filename):
    filename = filename or "arquivo"
    filename = filename.replace("/", "_").replace("\\", "_")
    filename = re.sub(r"[^a-zA-Z0-9_.-]", "_", filename)
    return filename[:180]


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def validate_label(label):
    return label in ("scam", "legitimate", "unknown")


def label_badge(label):
    if label == "scam":
        return '<span class="badge danger">Golpe</span>'
    if label == "legitimate":
        return '<span class="badge success">Legítimo</span>'
    return '<span class="badge warning">Desconhecido</span>'


def review_badge(status):
    status = status or "pending"
    if status == "approved":
        return '<span class="badge success">Aprovado</span>'
    if status == "rejected":
        return '<span class="badge danger">Rejeitado</span>'
    if status == "ignored":
        return '<span class="badge muted-badge">Ignorado</span>'
    return '<span class="badge warning">Pendente</span>'


def bool_badge(value, true_text="Sim", false_text="Não"):
    if value:
        return f'<span class="badge success">{h(true_text)}</span>'
    return f'<span class="badge muted-badge">{h(false_text)}</span>'


def validate_review_status(status):
    return status in ("pending", "approved", "rejected", "ignored")


def float_from_form(name, default=1.0, minimum=0.0, maximum=1.0):
    try:
        value = float(request.form.get(name, default))
    except Exception:
        value = default
    return max(minimum, min(maximum, value))


def json_loads_safe(value, default=None):
    if default is None:
        default = {}
    if not value:
        return default
    try:
        return json.loads(value)
    except Exception:
        return default


def pretty_json(value):
    if isinstance(value, str):
        value = json_loads_safe(value, value)
    try:
        return json.dumps(value, indent=2, ensure_ascii=False)
    except Exception:
        return str(value)


def normalize_url(url):
    if not url:
        return None

    url = url.strip()

    if url.startswith("www."):
        url = "https://" + url

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    return url


def normalize_domain(domain):
    if not domain:
        return None

    domain = domain.strip().lower()
    domain = domain.replace("http://", "").replace("https://", "")
    domain = domain.split("/")[0]
    domain = domain.replace("www.", "")

    return domain or None


def extract_domain_from_url(url):
    url = normalize_url(url)

    if not url:
        return None

    parsed = urlparse(url)
    return normalize_domain(parsed.netloc)


def extract_domain_from_email(address):
    if not address or "@" not in address:
        return None

    return normalize_domain(address.split("@")[-1])


def save_payload_file(payload, filename, folder, prefix=None):
    os.makedirs(folder, exist_ok=True)

    filename = safe_filename(filename)
    file_hash = sha256_bytes(payload)

    if prefix:
        final_name = f"{prefix}_{file_hash}_{filename}"
    else:
        final_name = f"{file_hash}_{filename}"

    file_path = os.path.join(folder, final_name)

    with open(file_path, "wb") as f:
        f.write(payload)

    return {
        "filename": filename,
        "file_path": file_path,
        "sha256": file_hash,
        "size_bytes": len(payload),
    }


def save_uploaded_file(file, folder):
    payload = file.read()

    return {
        **save_payload_file(payload, file.filename, folder),
        "content_type": file.content_type or "application/octet-stream",
    }


def decode_mime_header(value):
    if not value:
        return ""

    result = ""

    for text, charset in decode_header(value):
        if isinstance(text, bytes):
            result += text.decode(charset or "utf-8", errors="ignore")
        else:
            result += str(text)

    return result.strip()


def extract_links_from_text(text):
    if not text:
        return []

    links = URL_REGEX.findall(text)
    cleaned = []

    for link in links:
        link = link.strip().rstrip(".,);]}>\"'")
        link = normalize_url(link)

        if link and link not in cleaned:
            cleaned.append(link)

    return cleaned


def bool_from_form(name, default=False):
    value = request.form.get(name)

    if value is None:
        return default

    return value in ("1", "true", "on", "yes")


def int_from_form(name, default=5, minimum=1, maximum=50):
    try:
        value = int(request.form.get(name, default))
    except Exception:
        value = default

    return max(minimum, min(maximum, value))


# ==========================================================
# TABELAS EXTRAS DO ADMIN
# ==========================================================

def table_columns(cur, table_name):
    cur.execute(f"PRAGMA table_info({table_name})")
    return {row[1] for row in cur.fetchall()}


def add_column_if_missing(cur, table_name, column_name, ddl):
    if column_name not in table_columns(cur, table_name):
        cur.execute(f"ALTER TABLE {table_name} ADD COLUMN {ddl}")


def ensure_admin_tables():
    conn = get_conn()
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS admin_activity_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        level TEXT,
        message TEXT,
        context_json TEXT,
        created_at TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS admin_crawler_assets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER,
        page_url TEXT,
        asset_type TEXT,
        url TEXT,
        domain TEXT,
        created_at TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS admin_api_tokens (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        token_hash TEXT,
        token_preview TEXT,
        is_active INTEGER DEFAULT 1,
        created_at TEXT,
        last_used_at TEXT
    )
    """)


    cur.execute("""
    CREATE TABLE IF NOT EXISTS admin_auth_sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        token_hash TEXT NOT NULL UNIQUE,
        username TEXT NOT NULL,
        ip_address TEXT,
        user_agent TEXT,
        created_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        revoked_at TEXT
    )
    """)

    cur.execute("""
    CREATE INDEX IF NOT EXISTS idx_admin_auth_sessions_token
    ON admin_auth_sessions(token_hash)
    """)

    cur.execute("""
    CREATE INDEX IF NOT EXISTS idx_admin_auth_sessions_user
    ON admin_auth_sessions(username, expires_at)
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS model_training_jobs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        family TEXT,
        version TEXT,
        status TEXT,
        pid INTEGER,
        command_json TEXT,
        log_file TEXT,
        metrics_json TEXT,
        error TEXT,
        created_at TEXT,
        started_at TEXT,
        finished_at TEXT
    )
    """)


    cur.execute("""
    CREATE TABLE IF NOT EXISTS admin_antivirus_imports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        asset_type TEXT NOT NULL,
        original_filename TEXT,
        stored_filename TEXT,
        sha256 TEXT,
        size_bytes INTEGER DEFAULT 0,
        format TEXT,
        source_tag TEXT,
        status TEXT NOT NULL DEFAULT 'completed',
        items_imported INTEGER DEFAULT 0,
        storage_path TEXT,
        error TEXT,
        created_at TEXT NOT NULL
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS admin_antivirus_tests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        original_filename TEXT,
        sha256 TEXT,
        size_bytes INTEGER DEFAULT 0,
        detected_type TEXT,
        score REAL DEFAULT 0,
        confidence REAL DEFAULT 0,
        verdict TEXT,
        duration_ms REAL,
        result_json TEXT,
        created_at TEXT NOT NULL
    )
    """)

    cur.execute("CREATE INDEX IF NOT EXISTS idx_admin_av_imports_created ON admin_antivirus_imports(created_at)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_admin_av_imports_type ON admin_antivirus_imports(asset_type, status)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_admin_av_tests_created ON admin_antivirus_tests(created_at)")

    # Migração leve para o sistema de review. Não exige alterar db.py imediatamente.
    add_column_if_missing(cur, "training_samples", "review_status", "review_status TEXT DEFAULT 'pending'")
    add_column_if_missing(cur, "training_samples", "reviewed_at", "reviewed_at TEXT")
    add_column_if_missing(cur, "training_samples", "reviewer_notes", "reviewer_notes TEXT")
    add_column_if_missing(cur, "training_samples", "quality_score", "quality_score REAL DEFAULT 1.0")
    add_column_if_missing(cur, "training_samples", "use_for_training", "use_for_training INTEGER DEFAULT 1")

    cur.execute("""
    UPDATE training_samples
    SET review_status = CASE
        WHEN reviewed = 1 AND (review_status IS NULL OR review_status = 'pending') THEN 'approved'
        WHEN review_status IS NULL THEN 'pending'
        ELSE review_status
    END
    """)

    cur.execute("UPDATE training_samples SET use_for_training = 1 WHERE use_for_training IS NULL")
    cur.execute("UPDATE training_samples SET quality_score = 1.0 WHERE quality_score IS NULL")

    conn.commit()
    conn.close()


def admin_log(level, message, context=None):
    ensure_admin_tables()

    conn = get_conn()
    cur = conn.cursor()

    cur.execute("""
    INSERT INTO admin_activity_logs (
        level, message, context_json, created_at
    )
    VALUES (?, ?, ?, ?)
    """, (
        level,
        message,
        json.dumps(context or {}, ensure_ascii=False),
        now(),
    ))

    conn.commit()
    conn.close()


def save_crawler_asset(scan_id, page_url, asset_type, url):
    ensure_admin_tables()

    conn = get_conn()
    cur = conn.cursor()

    cur.execute("""
    INSERT INTO admin_crawler_assets (
        scan_id, page_url, asset_type, url, domain, created_at
    )
    VALUES (?, ?, ?, ?, ?, ?)
    """, (
        scan_id,
        page_url,
        asset_type,
        url,
        extract_domain_from_url(url),
        now(),
    ))

    conn.commit()
    conn.close()


def upsert_reputation_file_hash(
    sha256,
    file_type,
    label,
    risk_score=None,
    confidence=None,
    source=None,
    description=None,
):
    conn = get_conn()
    cur = conn.cursor()
    created = now()

    cur.execute("""
    INSERT INTO reputation_file_hashes (
        sha256, file_type, label, risk_score, confidence,
        source, description, created_at, updated_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(sha256) DO UPDATE SET
        file_type = excluded.file_type,
        label = excluded.label,
        risk_score = excluded.risk_score,
        confidence = excluded.confidence,
        source = excluded.source,
        description = excluded.description,
        updated_at = excluded.updated_at
    """, (
        sha256,
        file_type,
        label,
        risk_score,
        confidence,
        source,
        description,
        created,
        created,
    ))

    conn.commit()
    conn.close()


def update_training_link_result(row_id, final_url=None, status_code=None):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute("""
    UPDATE training_links
    SET final_url = ?, status_code = ?
    WHERE id = ?
    """, (
        final_url,
        status_code,
        row_id,
    ))

    conn.commit()
    conn.close()


# ==========================================================
# CRAWLER INTERNO DO ADMIN
# ==========================================================

def hostname_is_private(hostname):
    if PRIVATE_CRAWL_ALLOWED:
        return False

    if not hostname:
        return True

    try:
        ip = ipaddress.ip_address(hostname)

        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )

    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(hostname, None)

        for info in infos:
            ip = ipaddress.ip_address(info[4][0])

            if (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_reserved
                or ip.is_unspecified
            ):
                return True

    except Exception:
        return True

    return False


def validate_crawl_target(url):
    url = normalize_url(url)

    if not url:
        raise ValueError("URL vazia.")

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("A URL precisa usar HTTP ou HTTPS.")

    if not parsed.hostname:
        raise ValueError("URL sem hostname válido.")

    if hostname_is_private(parsed.hostname):
        raise ValueError(
            "Crawler bloqueou rede privada/local. "
            "Para permitir em ambiente de teste, defina GUARDIAN_ALLOW_PRIVATE_CRAWL=1."
        )

    return url


def get_ssl_info(url):
    parsed = urlparse(url)

    if parsed.scheme != "https":
        return {
            "has_ssl": False,
            "error": "URL não usa HTTPS",
        }

    hostname = parsed.hostname
    port = parsed.port or 443

    try:
        context = ssl.create_default_context()

        with socket.create_connection((hostname, port), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()

        return {
            "has_ssl": True,
            "tls_version": version,
            "cipher": cipher[0] if cipher else None,
            "cert_subject": cert.get("subject"),
            "cert_issuer": cert.get("issuer"),
            "cert_not_before": cert.get("notBefore"),
            "cert_not_after": cert.get("notAfter"),
        }

    except Exception as e:
        return {
            "has_ssl": False,
            "error": repr(e),
        }


def extract_html_assets(html, base_url):
    links = []
    images = []
    pdfs = []
    favicon_url = urljoin(base_url, "/favicon.ico")
    title = None

    if not html or BeautifulSoup is None:
        return {
            "title": title,
            "links": links,
            "images": images,
            "pdfs": pdfs,
            "favicon_url": favicon_url,
        }

    soup = BeautifulSoup(html, "html.parser")

    title_tag = soup.find("title")
    title = title_tag.get_text(strip=True) if title_tag else None

    icon = soup.find("link", rel=lambda x: x and "icon" in str(x).lower())

    if icon and icon.get("href"):
        favicon_url = urljoin(base_url, icon.get("href"))

    for tag in soup.find_all("a", href=True):
        full_url = urljoin(base_url, tag.get("href"))
        parsed = urlparse(full_url)

        if parsed.scheme not in ("http", "https"):
            continue

        clean_url = full_url.split("#")[0]

        if clean_url.lower().endswith(".pdf"):
            if clean_url not in pdfs:
                pdfs.append(clean_url)

        if clean_url not in links:
            links.append(clean_url)

    for tag in soup.find_all("img", src=True):
        img_url = urljoin(base_url, tag.get("src"))
        parsed = urlparse(img_url)

        if parsed.scheme in ("http", "https") and img_url not in images:
            images.append(img_url)

    return {
        "title": title,
        "links": links,
        "images": images,
        "pdfs": pdfs,
        "favicon_url": favicon_url,
    }


def fetch_favicon(favicon_url):
    try:
        response = requests.get(
            favicon_url,
            headers=DEFAULT_HEADERS,
            timeout=8,
            allow_redirects=True,
        )

        if response.status_code >= 400:
            return {
                "favicon_url": favicon_url,
                "favicon_found": False,
                "favicon_hash": None,
            }

        return {
            "favicon_url": favicon_url,
            "favicon_found": True,
            "favicon_hash": sha256_bytes(response.content),
            "favicon_size": len(response.content),
            "favicon_content_type": response.headers.get("Content-Type"),
        }

    except Exception as e:
        return {
            "favicon_url": favicon_url,
            "favicon_found": False,
            "error": repr(e),
        }


def collect_page_data(url):
    url = validate_crawl_target(url)

    result = {
        "url": url,
        "ok": False,
        "status_code": None,
        "final_url": None,
        "title": None,
        "headers": {},
        "server": None,
        "content_type": None,
        "links": [],
        "favicon": {},
        "ssl": {},
        "assets": {
            "images": [],
            "pdfs": [],
        },
        "error": None,
    }

    try:
        response = requests.get(
            url,
            headers=DEFAULT_HEADERS,
            timeout=15,
            allow_redirects=True,
        )

        result["ok"] = response.ok
        result["status_code"] = response.status_code
        result["final_url"] = response.url
        result["headers"] = dict(response.headers)
        result["server"] = response.headers.get("Server")
        result["content_type"] = response.headers.get("Content-Type")
        result["ssl"] = get_ssl_info(response.url)

        content_type = response.headers.get("Content-Type", "")

        if "text/html" in content_type.lower():
            extracted = extract_html_assets(response.text or "", response.url)

            result["title"] = extracted["title"]
            result["links"] = extracted["links"]
            result["assets"]["images"] = extracted["images"]
            result["assets"]["pdfs"] = extracted["pdfs"]
            result["favicon"] = fetch_favicon(extracted["favicon_url"])
        else:
            result["title"] = None
            result["links"] = []
            result["favicon"] = {}

    except Exception as e:
        result["error"] = repr(e)

    return result


def crawl_and_save_training(start_url, sample_id, label="unknown", max_pages=5):
    start_url = validate_crawl_target(start_url)
    base_domain = extract_domain_from_url(start_url)

    scan_id = save_training_website_scan(
        sample_id=sample_id,
        start_url=start_url,
        domain=base_domain,
        label=label,
    )

    visited = set()
    queue = [start_url]
    pages = []

    while queue and len(visited) < max_pages:
        url = queue.pop(0)

        if url in visited:
            continue

        if extract_domain_from_url(url) != base_domain:
            continue

        page_data = collect_page_data(url)
        pages.append(page_data)
        visited.add(url)

        save_training_website_page(scan_id, page_data)

        page_url = page_data.get("final_url") or page_data.get("url")

        for img_url in page_data.get("assets", {}).get("images", []):
            save_crawler_asset(scan_id, page_url, "image", img_url)

        for pdf_url in page_data.get("assets", {}).get("pdfs", []):
            save_crawler_asset(scan_id, page_url, "pdf", pdf_url)

        for link in page_data.get("links", []):
            if link not in visited and extract_domain_from_url(link) == base_domain:
                queue.append(link)

    directories = sorted({
        urlparse(page.get("final_url") or page.get("url")).path or "/"
        for page in pages
        if page.get("final_url") or page.get("url")
    })

    for path in directories:
        save_training_website_directory(scan_id, path)

    update_training_website_scan_total(scan_id, len(pages))

    admin_log(
        "INFO",
        "Crawler executado.",
        {
            "scan_id": scan_id,
            "start_url": start_url,
            "domain": base_domain,
            "total_pages": len(pages),
        },
    )

    return {
        "scan_id": scan_id,
        "start_url": start_url,
        "domain": base_domain,
        "total_pages": len(pages),
        "directories": directories,
        "pages": pages,
    }


# ==========================================================
# EMAIL PARSER
# ==========================================================

def extract_body_from_email(msg):
    texts = []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            disposition = part.get_content_disposition()

            if disposition == "attachment":
                continue

            try:
                payload = part.get_payload(decode=True)
            except Exception:
                payload = None

            if not payload:
                continue

            charset = part.get_content_charset() or "utf-8"

            if content_type in ("text/plain", "text/html"):
                text = payload.decode(charset, errors="ignore")

                if content_type == "text/html" and BeautifulSoup is not None:
                    text = BeautifulSoup(text, "html.parser").get_text("\n", strip=True)

                texts.append(text)
    else:
        try:
            payload = msg.get_payload(decode=True)
            charset = msg.get_content_charset() or "utf-8"

            if payload:
                texts.append(payload.decode(charset, errors="ignore"))

        except Exception:
            pass

    return "\n\n".join(texts).strip()


def collect_email_parts(msg):
    pdfs = []
    images = []

    if not msg.is_multipart():
        return pdfs, images

    for part in msg.walk():
        content_type = part.get_content_type()
        filename = part.get_filename() or ""

        try:
            payload = part.get_payload(decode=True)
        except Exception:
            payload = None

        if not payload:
            continue

        is_pdf = (
            content_type == "application/pdf"
            or filename.lower().endswith(".pdf")
        )

        is_image = content_type.startswith("image/")

        if is_pdf:
            pdfs.append({
                "filename": safe_filename(filename or "arquivo.pdf"),
                "content_type": content_type,
                "payload": payload,
                "size_bytes": len(payload),
            })

        elif is_image:
            extension = content_type.split("/")[-1] if "/" in content_type else "img"

            images.append({
                "filename": safe_filename(filename or f"imagem.{extension}"),
                "content_type": content_type,
                "payload": payload,
                "size_bytes": len(payload),
            })

    return pdfs, images


def process_uploaded_email(file, label, notes, analyze_websites=True, max_pages=3):
    raw = file.read()
    raw_saved = save_payload_file(
        raw,
        file.filename or "email.eml",
        RAW_EMAIL_DIR,
    )

    msg = email.message_from_bytes(raw, policy=policy.default)

    subject = decode_mime_header(str(msg.get("Subject", ""))) or "(sem assunto)"
    sender = str(msg.get("From", "") or "")
    message_id = str(msg.get("Message-ID", "") or f"manual-{raw_saved['sha256']}")
    body = extract_body_from_email(msg)
    links = extract_links_from_text(body)
    pdf_parts, image_parts = collect_email_parts(msg)

    sample_id = create_training_sample(
        label=label,
        source_type="email",
        source_name=subject,
        notes=notes,
        reviewed=0,
    )

    save_training_email(
        sample_id=sample_id,
        message_id=message_id,
        sender=sender,
        subject=subject,
        body=body,
        raw_path=raw_saved["file_path"],
        has_pdf=bool(pdf_parts),
        has_image=bool(image_parts),
        has_link=bool(links),
    )

    if body:
        save_training_text(
            sample_id=sample_id,
            text=body,
            text_type="email_body",
        )

    crawls = []

    for link in links:
        domain = extract_domain_from_url(link)

        link_row_id = save_training_link(
            sample_id=sample_id,
            url=link,
            domain=domain,
            label=label,
        )

        if domain:
            save_training_domain(
                sample_id=sample_id,
                domain=domain,
                label=label,
                is_verified=1 if label == "legitimate" else 0,
                source="email_upload",
            )

            upsert_reputation_domain(
                domain=domain,
                label=label,
                risk_score=0.9 if label == "scam" else 0.1,
                confidence=0.65,
                source="email_upload",
                notes=notes,
            )

        upsert_reputation_url(
            url=link,
            domain=domain,
            label=label,
            risk_score=0.9 if label == "scam" else 0.1,
            confidence=0.65,
            source="email_upload",
            notes=notes,
        )

        if analyze_websites:
            try:
                crawl_result = crawl_and_save_training(
                    start_url=link,
                    sample_id=sample_id,
                    label=label,
                    max_pages=max_pages,
                )

                crawls.append(crawl_result)

                first_page = crawl_result["pages"][0] if crawl_result["pages"] else {}
                update_training_link_result(
                    row_id=link_row_id,
                    final_url=first_page.get("final_url"),
                    status_code=first_page.get("status_code"),
                )

            except Exception as e:
                admin_log(
                    "ERROR",
                    "Erro ao executar crawler em link de e-mail.",
                    {
                        "link": link,
                        "error": repr(e),
                    },
                )

    for pdf in pdf_parts:
        saved = save_payload_file(
            pdf["payload"],
            pdf["filename"],
            PDF_DIR,
            prefix=f"sample_{sample_id}",
        )

        save_training_pdf(
            sample_id=sample_id,
            filename=saved["filename"],
            content_type=pdf["content_type"],
            file_path=saved["file_path"],
            size_bytes=saved["size_bytes"],
            sha256=saved["sha256"],
            extracted_text=None,
        )

        upsert_reputation_file_hash(
            sha256=saved["sha256"],
            file_type="pdf",
            label=label,
            risk_score=0.9 if label == "scam" else 0.1,
            confidence=0.6,
            source="email_upload",
            description=notes,
        )

    for image in image_parts:
        saved = save_payload_file(
            image["payload"],
            image["filename"],
            IMAGE_DIR,
            prefix=f"sample_{sample_id}",
        )

        save_training_image(
            sample_id=sample_id,
            filename=saved["filename"],
            content_type=image["content_type"],
            file_path=saved["file_path"],
            size_bytes=saved["size_bytes"],
            sha256=saved["sha256"],
            label=label,
        )

        upsert_reputation_image_hash(
            sha256=saved["sha256"],
            label=label,
            risk_score=0.9 if label == "scam" else 0.1,
            confidence=0.6,
            source="email_upload",
            description=notes,
        )

    admin_log(
        "INFO",
        "E-mail manual processado.",
        {
            "sample_id": sample_id,
            "subject": subject,
            "links": len(links),
            "pdfs": len(pdf_parts),
            "images": len(image_parts),
            "crawls": len(crawls),
        },
    )

    return {
        "sample_id": sample_id,
        "subject": subject,
        "links": links,
        "pdfs": len(pdf_parts),
        "images": len(image_parts),
        "crawls": crawls,
    }


# ==========================================================
# CONSULTAS
# ==========================================================

def count_table(table):
    allowed = {
        "guardian_emails",
        "guardian_pdfs",
        "guardian_images",
        "guardian_links",
        "guardian_analysis",
        "guardian_reports",
        "guardian_logs",
        "training_samples",
        "training_emails",
        "training_texts",
        "training_links",
        "training_domains",
        "training_pdfs",
        "training_images",
        "training_website_scans",
        "training_website_pages",
        "training_website_directories",
        "reputation_domains",
        "reputation_urls",
        "reputation_emails",
        "reputation_image_hashes",
        "reputation_file_hashes",
        "admin_activity_logs",
        "admin_crawler_assets",
        "admin_api_tokens",
        "model_training_jobs",
        "admin_documents",
        "admin_antivirus_imports",
        "admin_antivirus_tests",
    }

    if table not in allowed:
        return 0

    conn = get_conn()
    cur = conn.cursor()

    cur.execute(f"SELECT COUNT(*) AS total FROM {table}")
    row = cur.fetchone()

    conn.close()
    return row["total"] if row else 0


def fetch_all(sql, params=()):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(sql, params)
    rows = [dict(row) for row in cur.fetchall()]

    conn.close()
    return rows


def get_dashboard_stats():
    return {
        "emails": count_table("guardian_emails") + count_table("training_emails"),
        "samples": count_table("training_samples"),
        "links": count_table("training_links"),
        "domains": count_table("training_domains"),
        "pdfs": count_table("training_pdfs"),
        "images": count_table("training_images"),
        "scans": count_table("training_website_scans"),
        "pages": count_table("training_website_pages"),
        "reports": count_table("guardian_reports"),
        "logs": count_table("admin_activity_logs") + count_table("guardian_logs"),
    }


def recent_training_samples(limit=10):
    return fetch_all("""
    SELECT
        id,
        label,
        source_type,
        source_name,
        notes,
        reviewed,
        created_at
    FROM training_samples
    ORDER BY id DESC
    LIMIT ?
    """, (limit,))


def recent_scans(limit=10):
    return fetch_all("""
    SELECT
        id,
        sample_id,
        start_url,
        domain,
        total_pages,
        label,
        created_at
    FROM training_website_scans
    ORDER BY id DESC
    LIMIT ?
    """, (limit,))


def recent_links(limit=20):
    return fetch_all("""
    SELECT
        tl.id,
        tl.sample_id,
        tl.url,
        tl.final_url,
        tl.domain,
        tl.label,
        tl.status_code,
        tl.created_at
    FROM training_links tl
    ORDER BY tl.id DESC
    LIMIT ?
    """, (limit,))


def recent_activity_logs(limit=50):
    return fetch_all("""
    SELECT
        id,
        level,
        message,
        context_json,
        created_at
    FROM admin_activity_logs
    ORDER BY id DESC
    LIMIT ?
    """, (limit,))


def fetch_one(sql, params=()):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(sql, params)
    row = cur.fetchone()
    conn.close()
    return dict(row) if row else None


def scalar(sql, params=(), default=0):
    row = fetch_one(sql, params)
    if not row:
        return default
    try:
        return list(row.values())[0]
    except Exception:
        return default


def save_model_training_job(family, version, status, pid=None, command=None, log_file=None, error=None):
    ensure_admin_tables()
    conn = get_conn()
    cur = conn.cursor()
    created = now()
    cur.execute("""
    INSERT INTO model_training_jobs (
        family, version, status, pid, command_json, log_file, error, created_at, started_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        family,
        version,
        status,
        pid,
        json.dumps(command or [], ensure_ascii=False),
        log_file,
        error,
        created,
        created if status == "running" else None,
    ))
    conn.commit()
    row_id = cur.lastrowid
    conn.close()
    return row_id


def recent_model_jobs(limit=10):
    return fetch_all("""
    SELECT id, family, version, status, pid, log_file, error, created_at, started_at, finished_at
    FROM model_training_jobs
    ORDER BY id DESC
    LIMIT ?
    """, (limit,))


def finish_model_training_job(job_id, return_code, error=None):
    status = "completed" if return_code == 0 else "failed"
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
    UPDATE model_training_jobs
    SET status = ?, error = ?, finished_at = ?
    WHERE id = ?
    """, (status, error, now(), job_id))
    conn.commit()
    conn.close()


def watch_model_training_process(process, job_id, log_file):
    return_code = process.wait()
    error = None

    if return_code != 0:
        try:
            text = Path(log_file).read_text(encoding="utf-8", errors="ignore")
            error = text[-4000:] if text else f"Processo finalizado com código {return_code}."
        except Exception:
            error = f"Processo finalizado com código {return_code}."

    finish_model_training_job(job_id, return_code, error=error)


def dataset_quality_stats():
    ensure_admin_tables()
    return {
        "total": count_table("training_samples"),
        "pending": scalar("SELECT COUNT(*) FROM training_samples WHERE COALESCE(review_status, 'pending') = 'pending'"),
        "approved": scalar("SELECT COUNT(*) FROM training_samples WHERE COALESCE(review_status, 'pending') = 'approved' AND COALESCE(use_for_training, 1) = 1"),
        "rejected": scalar("SELECT COUNT(*) FROM training_samples WHERE COALESCE(review_status, 'pending') = 'rejected'"),
        "ignored": scalar("SELECT COUNT(*) FROM training_samples WHERE COALESCE(review_status, 'pending') = 'ignored'"),
        "scam": scalar("SELECT COUNT(*) FROM training_samples WHERE label = 'scam' AND COALESCE(review_status, 'pending') = 'approved' AND COALESCE(use_for_training, 1) = 1"),
        "legitimate": scalar("SELECT COUNT(*) FROM training_samples WHERE label = 'legitimate' AND COALESCE(review_status, 'pending') = 'approved' AND COALESCE(use_for_training, 1) = 1"),
        "unknown": scalar("SELECT COUNT(*) FROM training_samples WHERE label = 'unknown'"),
        "pdfs_without_text": scalar("""
            SELECT COUNT(*) FROM training_pdfs
            WHERE extracted_text IS NULL OR TRIM(extracted_text) = ''
        """),
    }


def review_samples(status="pending", label="all", source_type="all", q="", limit=150):
    ensure_admin_tables()
    clauses = []
    params = []

    if status and status != "all":
        clauses.append("COALESCE(review_status, 'pending') = ?")
        params.append(status)
    if label and label != "all":
        clauses.append("label = ?")
        params.append(label)
    if source_type and source_type != "all":
        clauses.append("source_type = ?")
        params.append(source_type)
    if q:
        clauses.append("(source_name LIKE ? OR notes LIKE ? OR reviewer_notes LIKE ?)")
        like = f"%{q}%"
        params.extend([like, like, like])

    where = "WHERE " + " AND ".join(clauses) if clauses else ""
    params.append(limit)

    return fetch_all(f"""
    SELECT
        id, label, source_type, source_name, notes, reviewed,
        COALESCE(review_status, 'pending') AS review_status,
        reviewed_at, reviewer_notes,
        COALESCE(quality_score, 1.0) AS quality_score,
        COALESCE(use_for_training, 1) AS use_for_training,
        created_at
    FROM training_samples
    {where}
    ORDER BY
        CASE COALESCE(review_status, 'pending')
            WHEN 'pending' THEN 0
            WHEN 'approved' THEN 1
            WHEN 'rejected' THEN 2
            ELSE 3
        END,
        id DESC
    LIMIT ?
    """, tuple(params))


def get_sample(sample_id):
    ensure_admin_tables()
    return fetch_one("""
    SELECT
        id, label, source_type, source_name, notes, reviewed,
        COALESCE(review_status, 'pending') AS review_status,
        reviewed_at, reviewer_notes,
        COALESCE(quality_score, 1.0) AS quality_score,
        COALESCE(use_for_training, 1) AS use_for_training,
        created_at
    FROM training_samples
    WHERE id = ?
    """, (sample_id,))


def get_sample_details(sample_id):
    return {
        "sample": get_sample(sample_id),
        "texts": fetch_all("SELECT * FROM training_texts WHERE sample_id = ? ORDER BY id DESC", (sample_id,)),
        "emails": fetch_all("SELECT * FROM training_emails WHERE sample_id = ? ORDER BY id DESC", (sample_id,)),
        "links": fetch_all("SELECT * FROM training_links WHERE sample_id = ? ORDER BY id DESC", (sample_id,)),
        "domains": fetch_all("SELECT * FROM training_domains WHERE sample_id = ? ORDER BY id DESC", (sample_id,)),
        "pdfs": fetch_all("SELECT * FROM training_pdfs WHERE sample_id = ? ORDER BY id DESC", (sample_id,)),
        "images": fetch_all("SELECT * FROM training_images WHERE sample_id = ? ORDER BY id DESC", (sample_id,)),
        "scans": fetch_all("SELECT * FROM training_website_scans WHERE sample_id = ? ORDER BY id DESC", (sample_id,)),
    }


def sample_preview(sample_id, max_len=220):
    row = fetch_one("SELECT text FROM training_texts WHERE sample_id = ? ORDER BY id DESC LIMIT 1", (sample_id,))
    if row and row.get("text"):
        value = re.sub(r"\s+", " ", row["text"]).strip()
        return value[:max_len] + ("..." if len(value) > max_len else "")

    row = fetch_one("SELECT url FROM training_links WHERE sample_id = ? ORDER BY id DESC LIMIT 1", (sample_id,))
    if row and row.get("url"):
        return row["url"][:max_len]

    row = fetch_one("SELECT filename FROM training_pdfs WHERE sample_id = ? ORDER BY id DESC LIMIT 1", (sample_id,))
    if row and row.get("filename"):
        return "PDF: " + row["filename"]

    row = fetch_one("SELECT filename FROM training_images WHERE sample_id = ? ORDER BY id DESC LIMIT 1", (sample_id,))
    if row and row.get("filename"):
        return "Imagem: " + row["filename"]

    return "-"


def set_review_status(sample_id, label=None, review_status="approved", use_for_training=True, quality_score=1.0, reviewer_notes=None):
    if not validate_review_status(review_status):
        raise ValueError("Status de revisão inválido.")
    if label and not validate_label(label):
        raise ValueError("Label inválida.")

    reviewed = 1 if review_status in ("approved", "rejected", "ignored") else 0
    reviewed_at = now() if reviewed else None

    conn = get_conn()
    cur = conn.cursor()
    if label:
        cur.execute("""
        UPDATE training_samples
        SET label = ?, reviewed = ?, review_status = ?, reviewed_at = ?,
            reviewer_notes = ?, quality_score = ?, use_for_training = ?
        WHERE id = ?
        """, (label, reviewed, review_status, reviewed_at, reviewer_notes, quality_score, int(use_for_training), sample_id))
        cur.execute("UPDATE training_links SET label = ? WHERE sample_id = ?", (label, sample_id))
        cur.execute("UPDATE training_domains SET label = ? WHERE sample_id = ?", (label, sample_id))
        cur.execute("UPDATE training_images SET label = ? WHERE sample_id = ?", (label, sample_id))
        cur.execute("UPDATE training_website_scans SET label = ? WHERE sample_id = ?", (label, sample_id))
    else:
        cur.execute("""
        UPDATE training_samples
        SET reviewed = ?, review_status = ?, reviewed_at = ?,
            reviewer_notes = ?, quality_score = ?, use_for_training = ?
        WHERE id = ?
        """, (reviewed, review_status, reviewed_at, reviewer_notes, quality_score, int(use_for_training), sample_id))
    conn.commit()
    conn.close()


def apply_reputation_from_sample(sample_id, label, notes=None):
    risk = 0.9 if label == "scam" else 0.1 if label == "legitimate" else 0.5
    confidence = 0.85 if label in ("scam", "legitimate") else 0.5

    for row in fetch_all("SELECT domain FROM training_domains WHERE sample_id = ? AND domain IS NOT NULL", (sample_id,)):
        upsert_reputation_domain(row["domain"], label, risk_score=risk, confidence=confidence, source="admin_review", notes=notes)

    for row in fetch_all("SELECT url, domain FROM training_links WHERE sample_id = ? AND url IS NOT NULL", (sample_id,)):
        upsert_reputation_url(row["url"], row["domain"], label, risk_score=risk, confidence=confidence, source="admin_review", notes=notes)

    for row in fetch_all("SELECT sha256 FROM training_pdfs WHERE sample_id = ? AND sha256 IS NOT NULL", (sample_id,)):
        upsert_reputation_file_hash(row["sha256"], "pdf", label, risk_score=risk, confidence=confidence, source="admin_review", description=notes)

    for row in fetch_all("SELECT sha256, phash, dhash FROM training_images WHERE sample_id = ? AND sha256 IS NOT NULL", (sample_id,)):
        upsert_reputation_image_hash(row["sha256"], label, phash=row.get("phash"), dhash=row.get("dhash"), risk_score=risk, confidence=confidence, source="admin_review", description=notes)


def get_scan(scan_id):
    return fetch_one("SELECT * FROM training_website_scans WHERE id = ?", (scan_id,))


def get_scan_pages(scan_id):
    return fetch_all("SELECT * FROM training_website_pages WHERE scan_id = ? ORDER BY id ASC", (scan_id,))


def get_scan_assets(scan_id):
    return fetch_all("SELECT * FROM admin_crawler_assets WHERE scan_id = ? ORDER BY id DESC", (scan_id,))


def get_scan_directories(scan_id):
    return fetch_all("SELECT * FROM training_website_directories WHERE scan_id = ? ORDER BY path ASC", (scan_id,))


# ==========================================================
# HTML HELPERS
# ==========================================================

def stat_card(value, label):
    return f"""
    <div class="card stat-card">
        <div class="stat-value">{h(value)}</div>
        <div class="stat-label">{h(label)}</div>
    </div>
    """


def table_html(headers, rows, empty_message="Nenhum dado encontrado."):
    if not rows:
        return f"""
        <div class="empty-state">
            <h2>{h(empty_message)}</h2>
            <p>Quando novos dados forem inseridos, eles aparecerão aqui.</p>
        </div>
        """

    thead = "".join(f"<th>{h(header)}</th>" for header in headers)
    tbody = ""

    for row in rows:
        tbody += "<tr>"
        for value in row:
            tbody += f"<td>{value}</td>"
        tbody += "</tr>"

    return f"""
    <div class="table-wrap">
        <table>
            <thead>
                <tr>{thead}</tr>
            </thead>
            <tbody>{tbody}</tbody>
        </table>
    </div>
    """


GLOBAL_PAGE_CSS = """
.stats-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 16px;
    margin-bottom: 18px;
}

.stat-card {
    min-height: 112px;
}

.stat-value {
    font-size: 30px;
    font-weight: 900;
    margin-bottom: 4px;
}

.stat-label {
    color: var(--muted);
    font-size: 13px;
}

.section-grid {
    display: grid;
    grid-template-columns: 1.15fr .85fr;
    gap: 18px;
}

.training-layout {
    display: grid;
    grid-template-columns: 250px minmax(0, 1fr);
    gap: 18px;
}

.training-menu {
    position: sticky;
    top: 92px;
    align-self: start;
}

.training-menu button {
    width: 100%;
    justify-content: flex-start;
    margin-bottom: 8px;
}

.inline-actions {
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
    align-items: center;
}

.code-box {
    background: var(--panel-3);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px;
    overflow: auto;
    color: var(--muted);
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 12px;
}

.status-dot {
    width: 9px;
    height: 9px;
    border-radius: 999px;
    display: inline-block;
    background: var(--success);
    margin-right: 6px;
}

.badge.muted-badge {
    background: rgba(148, 163, 184, .12);
    color: var(--muted);
    border-color: rgba(148, 163, 184, .25);
}

.review-card {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    gap: 16px;
    align-items: start;
    padding: 16px;
    border: 1px solid var(--border);
    border-radius: 14px;
    background: var(--panel-2);
    margin-bottom: 12px;
}

.review-title { font-weight: 900; margin-bottom: 6px; }
.review-meta { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 8px; }
.review-preview { color: var(--muted); font-size: 13px; line-height: 1.5; }
.review-actions form { margin: 0 0 8px 0; }
.review-actions .btn { width: 100%; justify-content: center; }

.detail-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 18px;
}

.kv-table th { width: 190px; }

.btn-small {
    padding: 8px 10px;
    font-size: 12px;
}

.btn-danger {
    background: rgba(239, 68, 68, .14);
    color: var(--danger);
    border-color: rgba(239, 68, 68, .35);
}

@media (max-width: 1000px) {
    .stats-grid,
    .section-grid,
    .training-layout {
        grid-template-columns: 1fr;
    }

    .training-menu {
        position: relative;
        top: auto;
    }
}
"""

GLOBAL_PAGE_JS = """
console.log("Guardian Admin carregado");
"""



# ==========================================================
# MODELOS / BERTIMBAU
# ==========================================================

def validate_model_family(family):
    return family in MODEL_FAMILIES


def validate_model_version(version):
    return bool(version and re.fullmatch(r"\d+\.\d+", version.strip()))


def model_root_dir():
    root = Path(MODELS_DIR)
    root.mkdir(parents=True, exist_ok=True)

    for family in MODEL_FAMILIES:
        (root / family).mkdir(parents=True, exist_ok=True)

    return root


def model_family_dir(family):
    if not validate_model_family(family):
        raise ValueError("Família de modelo inválida.")

    return model_root_dir() / family


def model_version_dir(family, version):
    if not validate_model_version(version):
        raise ValueError("Versão inválida. Use formato x.x, por exemplo 0.1 ou 0.2.")

    return model_family_dir(family) / version


def model_current_json_path(family):
    return model_family_dir(family) / "current.json"


def read_json_file(path, default=None):
    path = Path(path)

    if not path.exists():
        return default

    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def write_json_file(path, payload):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def directory_size_bytes(path):
    path = Path(path)
    total = 0

    if not path.exists():
        return 0

    for item in path.rglob("*"):
        if item.is_file():
            try:
                total += item.stat().st_size
            except Exception:
                pass

    return total


def human_size(size_bytes):
    try:
        size_bytes = float(size_bytes or 0)
    except Exception:
        return "0 B"

    units = ["B", "KB", "MB", "GB", "TB"]
    index = 0

    while size_bytes >= 1024 and index < len(units) - 1:
        size_bytes /= 1024
        index += 1

    if index == 0:
        return f"{int(size_bytes)} {units[index]}"

    return f"{size_bytes:.1f} {units[index]}"


def get_current_model_payload(family):
    payload = read_json_file(model_current_json_path(family), default=None)

    if not payload:
        return None

    # Compatibilidade com o current.json criado pelo bertimbau_trainer.py.
    if "enabled" not in payload:
        payload["enabled"] = True

    return payload


def set_current_model_payload(family, version, enabled=True):
    version_dir = model_version_dir(family, version)

    if not version_dir.exists():
        raise FileNotFoundError("Modelo não encontrado.")

    payload = {
        "family": family,
        "version": version,
        "path": str(version_dir),
        "enabled": bool(enabled),
        "updated_at": now(),
    }

    write_json_file(model_current_json_path(family), payload)
    return payload


def disable_current_model(family):
    payload = get_current_model_payload(family)

    if not payload:
        return None

    payload["enabled"] = False
    payload["updated_at"] = now()
    write_json_file(model_current_json_path(family), payload)
    return payload


def clear_current_model_if_version(family, version):
    current = get_current_model_payload(family)

    if not current or current.get("version") != version:
        return

    path = model_current_json_path(family)

    if path.exists():
        path.unlink()


def get_model_versions(family):
    family_dir = model_family_dir(family)
    versions = []

    for item in family_dir.iterdir():
        if item.is_dir() and validate_model_version(item.name):
            versions.append(item.name)

    versions.sort(key=lambda value: tuple(map(int, value.split("."))))
    return versions


def get_model_entry(family, version):
    version_dir = model_version_dir(family, version)
    current = get_current_model_payload(family) or {}
    metadata = read_json_file(version_dir / "guardian_model.json", default={}) or {}
    stat = version_dir.stat()

    metrics = metadata.get("metrics") or {}
    is_current = current.get("version") == version
    is_enabled = bool(is_current and current.get("enabled", True))

    return {
        "family": family,
        "family_label": MODEL_FAMILIES[family]["label"],
        "version": version,
        "path": str(version_dir),
        "size": human_size(directory_size_bytes(version_dir)),
        "created_at": metadata.get("created_at") or datetime.fromtimestamp(stat.st_mtime).isoformat(timespec="seconds"),
        "base_model": metadata.get("base_model") or "-",
        "total_samples": metadata.get("total_samples") or "-",
        "train_samples": metadata.get("train_samples") or "-",
        "eval_samples": metadata.get("eval_samples") or "-",
        "eval_accuracy": metrics.get("eval_accuracy") or metrics.get("accuracy") or "-",
        "eval_f1": metrics.get("eval_f1") or metrics.get("f1") or "-",
        "is_current": is_current,
        "is_enabled": is_enabled,
    }


def list_model_entries():
    entries = []

    for family in MODEL_FAMILIES:
        for version in get_model_versions(family):
            entries.append(get_model_entry(family, version))

    entries.sort(key=lambda item: (item["family"], tuple(map(int, item["version"].split(".")))), reverse=True)
    return entries


def count_model_training_rows(family):
    review_filter = """
          AND COALESCE(ts.review_status, 'pending') = 'approved'
          AND COALESCE(ts.use_for_training, 1) = 1
    """

    if family == "email_bert":
        rows = fetch_all(f"""
        SELECT COUNT(*) AS total
        FROM training_texts tt
        JOIN training_samples ts ON ts.id = tt.sample_id
        WHERE tt.text IS NOT NULL
          AND TRIM(tt.text) != ''
          AND ts.label IN ('scam', 'legitimate')
          {review_filter}
        """)
        return rows[0]["total"] if rows else 0

    if family == "pdf_bert":
        rows = fetch_all(f"""
        SELECT COUNT(*) AS total
        FROM training_pdfs tp
        JOIN training_samples ts ON ts.id = tp.sample_id
        WHERE ts.label IN ('scam', 'legitimate')
          {review_filter}
          AND (
              tp.file_path IS NOT NULL
              OR (tp.extracted_text IS NOT NULL AND TRIM(tp.extracted_text) != '')
          )
        """)
        return rows[0]["total"] if rows else 0

    return 0

def resolve_bertimbau_trainer_path():
    candidates = []
    configured = Path(BERTIMBAU_TRAINER_PATH)

    if configured.is_absolute():
        candidates.append(configured)
    else:
        candidates.append(Path.cwd() / configured)
        candidates.append(Path(__file__).resolve().parent / configured)

    for candidate in candidates:
        if candidate.exists():
            return candidate

    return candidates[0]


def create_filtered_training_db(family):
    """
    Cria uma cópia temporária do guardian.db apenas com amostras aprovadas.
    Isso permite que o bertimbau_trainer.py continue igual, mas o treino respeite o review.
    """
    src = Path(GUARDIAN_DB_PATH)
    if not src.exists():
        # fallback para projetos que ainda usam db.py com DB_PATH fixo
        src = Path("guardian.db")

    if not src.exists():
        return GUARDIAN_DB_PATH

    output_dir = Path("storage/model_training_dbs")
    output_dir.mkdir(parents=True, exist_ok=True)
    dest = output_dir / f"{family}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db"

    src_conn = sqlite3.connect(str(src))
    dest_conn = sqlite3.connect(str(dest))
    src_conn.backup(dest_conn)
    src_conn.close()

    dest_conn.row_factory = sqlite3.Row
    dest_conn.execute("PRAGMA foreign_keys = ON")
    cur = dest_conn.cursor()

    cur.execute("""
    DELETE FROM training_samples
    WHERE NOT (
        COALESCE(review_status, 'pending') = 'approved'
        AND COALESCE(use_for_training, 1) = 1
        AND label IN ('scam', 'legitimate')
    )
    """)

    # Defesa extra caso algum SQLite antigo não aplique cascade como esperado.
    cur.execute("DELETE FROM training_texts WHERE sample_id NOT IN (SELECT id FROM training_samples)")
    cur.execute("DELETE FROM training_pdfs WHERE sample_id NOT IN (SELECT id FROM training_samples)")
    cur.execute("DELETE FROM training_links WHERE sample_id NOT IN (SELECT id FROM training_samples)")
    cur.execute("DELETE FROM training_domains WHERE sample_id NOT IN (SELECT id FROM training_samples)")
    cur.execute("DELETE FROM training_images WHERE sample_id NOT IN (SELECT id FROM training_samples)")
    cur.execute("DELETE FROM training_emails WHERE sample_id NOT IN (SELECT id FROM training_samples)")
    cur.execute("DELETE FROM training_website_scans WHERE sample_id NOT IN (SELECT id FROM training_samples)")

    dest_conn.commit()
    dest_conn.close()
    return str(dest)


def start_model_training_process(family, version=None, epochs=3, batch_size=8, extract_pdf_text=False, set_current=True):
    if not validate_model_family(family):
        raise ValueError("Família de modelo inválida.")

    if version and not validate_model_version(version):
        raise ValueError("Nome/versão inválido. Use formato x.x, por exemplo 0.1 ou 0.2.")

    trainer_path = resolve_bertimbau_trainer_path()

    if not trainer_path.exists():
        raise FileNotFoundError(
            f"bertimbau_trainer.py não encontrado em {trainer_path}. "
            "Defina GUARDIAN_BERTIMBAU_TRAINER ou coloque o arquivo na raiz do projeto."
        )

    family_config = MODEL_FAMILIES[family]
    training_db_path = create_filtered_training_db(family)
    command = [
        sys.executable,
        str(trainer_path),
        family_config["train_command"],
        "--db",
        training_db_path,
        "--models-dir",
        MODELS_DIR,
        "--epochs",
        str(epochs),
        "--batch-size",
        str(batch_size),
    ]

    if version:
        command.extend(["--version", version])

    if family == "pdf_bert" and extract_pdf_text:
        command.append("--extract-pdf-text")

    if not set_current:
        command.append("--no-set-current")

    log_dir = Path(MODEL_TRAINING_LOG_DIR)
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / f"{family}_{version or 'auto'}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"

    with open(log_file, "ab") as output:
        process = subprocess.Popen(
            command,
            stdout=output,
            stderr=subprocess.STDOUT,
            cwd=str(Path.cwd()),
        )

    job_id = save_model_training_job(
        family=family,
        version=version or "auto",
        status="running",
        pid=process.pid,
        command=command,
        log_file=str(log_file),
    )

    watcher = threading.Thread(
        target=watch_model_training_process,
        args=(process, job_id, str(log_file)),
        name=f"guardian-model-training-{job_id}",
        daemon=True,
    )
    watcher.start()

    admin_log(
        "INFO",
        "Treinamento de modelo iniciado.",
        {
            "family": family,
            "version": version or "auto",
            "pid": process.pid,
            "command": command,
            "log_file": str(log_file),
        },
    )

    return {
        "job_id": job_id,
        "pid": process.pid,
        "log_file": str(log_file),
        "command": command,
    }


def predict_with_trainer(family, text, version=None):
    trainer_path = resolve_bertimbau_trainer_path()
    if not trainer_path.exists():
        raise FileNotFoundError("bertimbau_trainer.py não encontrado.")

    command = [
        sys.executable,
        str(trainer_path),
        "predict-text",
        "--models-dir",
        MODELS_DIR,
        "--family",
        family,
        "--text",
        text,
    ]

    if version:
        command.extend(["--version", version])

    completed = subprocess.run(command, capture_output=True, text=True, timeout=120)
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr or completed.stdout or "Erro ao testar modelo.")

    return json.loads(completed.stdout)


def build_models_table(entries):
    if not entries:
        return """
        <div class="empty-state">
            <h2>Nenhum modelo treinado ainda.</h2>
            <p>Use o formulário acima para gerar o primeiro BERTimbau.</p>
        </div>
        """

    rows = []

    for item in entries:
        enabled_checked = "checked" if item["is_enabled"] else ""
        current_badge = '<span class="badge success">Atual</span>' if item["is_current"] else '<span class="badge warning">Inativo</span>'
        use_label = "Usar" if not item["is_enabled"] else "Em uso"

        rows.append([
            h(item["family_label"]),
            f"<strong>{h(item['version'])}</strong><br>{current_badge}",
            h(item["total_samples"]),
            h(item["eval_accuracy"]),
            h(item["eval_f1"]),
            h(item["size"]),
            h(item["created_at"]),
            f"""
            <form method="POST" action="{url_for('admin.models_use')}" class="inline-form">
                <input type="hidden" name="family" value="{h(item['family'])}">
                <input type="hidden" name="version" value="{h(item['version'])}">
                <label class="model-toggle">
                    <input type="checkbox" name="use_model" value="1" {enabled_checked} onchange="this.form.submit()">
                    {h(use_label)}
                </label>
            </form>
            """,
            f"""
            <div class="inline-actions">
                <a class="btn btn-small" href="{url_for('admin.models_download', family=item['family'], version=item['version'])}">Baixar</a>
                <form method="POST" action="{url_for('admin.models_delete')}" onsubmit="return confirm('Deletar este modelo?');">
                    <input type="hidden" name="family" value="{h(item['family'])}">
                    <input type="hidden" name="version" value="{h(item['version'])}">
                    <button class="btn btn-danger btn-small" type="submit">Deletar</button>
                </form>
            </div>
            """,
        ])

    return table_html(
        ["Família", "Modelo", "Amostras", "Accuracy", "F1", "Tamanho", "Criado em", "Uso", "Ações"],
        rows,
    )

# ==========================================================
# GUARDIAN ANTIVIRUS - CONTROL CENTER
# ==========================================================

AV_YARA_EXTENSIONS = {"yar", "yara"}
AV_HASH_EXTENSIONS = {"hdb", "hsb", "mdb", "msb", "txt", "csv", "json", "cvd", "cld"}
AV_MAX_RULE_BYTES = 50 * 1024 * 1024
AV_MAX_SIGNATURE_BYTES = 250 * 1024 * 1024
AV_MAX_TEST_BYTES = 128 * 1024 * 1024


def _av_runtime():
    from guardian_antivirus.config import AntivirusConfig

    config = AntivirusConfig()
    config.ensure_dirs()
    uploaded_rules = (config.rules_dir / "uploaded").resolve()
    imports_dir = (PROJECT_ROOT / "storage" / "guardian_antivirus" / "imports").resolve()
    admin_test_dir = (PROJECT_ROOT / "storage" / "guardian_antivirus" / "admin_tests").resolve()
    uploaded_rules.mkdir(parents=True, exist_ok=True)
    imports_dir.mkdir(parents=True, exist_ok=True)
    admin_test_dir.mkdir(parents=True, exist_ok=True)
    return config, uploaded_rules, imports_dir, admin_test_dir


def _av_dependency_status():
    import importlib.util

    dependencies = {
        "yara-python": "yara",
        "pefile": "pefile",
        "py7zr": "py7zr",
        "rarfile": "rarfile",
    }
    return {
        label: bool(importlib.util.find_spec(module))
        for label, module in dependencies.items()
    }


def _av_rule_count(path):
    try:
        content = Path(path).read_text(encoding="utf-8", errors="ignore")
        return len(
            re.findall(
                r"(?m)^\s*(?:private\s+|global\s+)?rule\s+[A-Za-z0-9_]+",
                content,
            )
        )
    except Exception:
        return 0


def _av_yara_validate(path):
    try:
        import yara  # type: ignore
    except Exception as exc:
        return False, f"yara-python indisponível: {exc!r}"

    try:
        yara.compile(filepath=str(path))
        return True, None
    except Exception as exc:
        return False, str(exc)


def _av_unique_name(folder, filename):
    filename = safe_filename(filename)
    target = Path(folder) / filename
    if not target.exists():
        return target

    stem = target.stem
    suffix = target.suffix
    return Path(folder) / (
        f"{stem}_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}{suffix}"
    )


def _av_record_import(
    *,
    asset_type,
    original_filename,
    stored_filename,
    sha256,
    size_bytes,
    format,
    source_tag=None,
    status="completed",
    items_imported=0,
    storage_path=None,
    error=None,
):
    ensure_admin_tables()
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO admin_antivirus_imports (
            asset_type, original_filename, stored_filename, sha256, size_bytes,
            format, source_tag, status, items_imported, storage_path, error, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            asset_type,
            original_filename,
            stored_filename,
            sha256,
            int(size_bytes or 0),
            format,
            source_tag,
            status,
            int(items_imported or 0),
            storage_path,
            error,
            now(),
        ),
    )
    conn.commit()
    row_id = cur.lastrowid
    conn.close()
    return row_id


def _av_recent_imports(limit=30):
    ensure_admin_tables()
    return fetch_all(
        """
        SELECT id, asset_type, original_filename, stored_filename, sha256, size_bytes,
               format, source_tag, status, items_imported, storage_path, error, created_at
        FROM admin_antivirus_imports
        ORDER BY id DESC LIMIT ?
        """,
        (limit,),
    )


def _av_recent_tests(limit=20):
    ensure_admin_tables()
    return fetch_all(
        """
        SELECT id, original_filename, sha256, size_bytes, detected_type,
               score, confidence, verdict, duration_ms, created_at
        FROM admin_antivirus_tests
        ORDER BY id DESC LIMIT ?
        """,
        (limit,),
    )


def _av_list_rules(limit=250):
    config, uploaded_rules, _, _ = _av_runtime()
    root = config.rules_dir.resolve()
    candidates = (
        list(root.rglob("*.yar"))
        + list(root.rglob("*.yara"))
        + list(root.rglob("*.yar.disabled"))
        + list(root.rglob("*.yara.disabled"))
    )
    files = []
    for path in sorted(set(candidates), key=lambda item: str(item).lower()):
        try:
            resolved = path.resolve()
            relative = resolved.relative_to(root).as_posix()
            managed = uploaded_rules == resolved.parent or uploaded_rules in resolved.parents
            active = not resolved.name.endswith(".disabled")
            stat = resolved.stat()
            files.append(
                {
                    "name": resolved.name[:-9] if not active else resolved.name,
                    "relative": relative,
                    "active": active,
                    "managed": managed,
                    "size_bytes": stat.st_size,
                    "rules": _av_rule_count(resolved),
                    "modified_at": datetime.fromtimestamp(stat.st_mtime).isoformat(
                        timespec="seconds"
                    ),
                }
            )
        except Exception:
            continue
    return files[:limit], len(files)


def _av_signature_stats():
    config, _, _, _ = _av_runtime()
    try:
        from guardian_antivirus.signature_db import database_stats

        return database_stats(config.signature_db)
    except Exception as exc:
        return {
            "total": 0,
            "by_type": {},
            "sources": [],
            "families": 0,
            "size_bytes": 0,
            "error": repr(exc),
        }


def _av_engine_status():
    config, _, _, _ = _av_runtime()
    dependencies = _av_dependency_status()
    rule_files, rule_files_total = _av_list_rules(limit=10000)
    active_rule_files = sum(1 for item in rule_files if item["active"])
    total_rule_defs = sum(item["rules"] for item in rule_files if item["active"])
    signature_stats = _av_signature_stats()
    return {
        "config": config,
        "dependencies": dependencies,
        "rule_files": rule_files_total,
        "active_rule_files": active_rule_files,
        "rule_definitions": total_rule_defs,
        "signature_stats": signature_stats,
        "yara_ok": dependencies.get("yara-python", False) and active_rule_files > 0,
        "hash_ok": bool(config.enable_hash_db),
        "archive_ok": bool(config.enable_archives),
        "static_ok": bool(config.enable_static),
    }


def _av_import_one_signature(stored_path):
    config, _, _, _ = _av_runtime()
    from guardian_antivirus.signature_db import (
        import_clamav_hash_file,
        import_generic_hash_file,
        import_json_hash_file,
    )

    path = Path(stored_path)
    ext = path.suffix.lower().lstrip(".")
    source_tag = f"admin:{path.name}"

    if ext in {"hdb", "hsb", "mdb", "msb"}:
        source_tag = f"clamav:{path.name}"
        return (
            import_clamav_hash_file(config.signature_db, path, source=source_tag),
            source_tag,
        )

    if ext in {"txt", "csv"}:
        return (
            import_generic_hash_file(config.signature_db, path, source=source_tag),
            source_tag,
        )

    if ext == "json":
        return (
            import_json_hash_file(config.signature_db, path, source=source_tag),
            source_tag,
        )

    if ext in {"cvd", "cld"}:
        sigtool = shutil.which("sigtool")
        if not sigtool:
            raise RuntimeError(
                "sigtool não está instalado. Instale o ClamAV para importar .cvd/.cld."
            )

        import tempfile

        total = 0
        with tempfile.TemporaryDirectory(prefix="guardian_sigtool_") as tmp:
            completed = subprocess.run(
                [sigtool, "--unpack", str(path)],
                cwd=tmp,
                capture_output=True,
                text=True,
                timeout=180,
            )
            if completed.returncode != 0:
                raise RuntimeError(
                    completed.stderr
                    or completed.stdout
                    or "sigtool --unpack falhou"
                )

            extracted = []
            for suffix in ("*.hdb", "*.hsb", "*.mdb", "*.msb"):
                extracted.extend(Path(tmp).rglob(suffix))

            if not extracted:
                raise RuntimeError(
                    "A base foi descompactada, mas nenhuma assinatura hash suportada foi encontrada."
                )

            bundle_source = f"clamav_bundle:{path.name}"
            for child in extracted:
                total += import_clamav_hash_file(
                    config.signature_db,
                    child,
                    source=bundle_source,
                )

        return total, bundle_source

    raise ValueError("Formato de assinatura não suportado.")


def _av_test_result_tree(node, depth=0, max_depth=5):
    if not isinstance(node, dict) or depth > max_depth:
        return ""

    score = float(node.get("score") or 0)
    verdict = h(node.get("verdict_label") or node.get("verdict") or "-")
    filename = h(node.get("filename") or "arquivo")
    detected = h(node.get("detected_type") or "-")
    cls = "danger" if score >= 7.5 else "warning" if score >= 2.5 else "success"
    children = "".join(
        _av_test_result_tree(child, depth + 1, max_depth)
        for child in (node.get("children") or [])
    )

    return (
        f'<div class="av-tree-node depth-{min(depth, 5)}">'
        f'<div><strong>{filename}</strong> '
        f'<span class="badge {cls}">{score:.2f}/10</span> '
        f'<span class="muted">{detected} · {verdict}</span></div>'
        f'{children}</div>'
    )


def build_antivirus_page():
    try:
        status = _av_engine_status()
    except Exception as exc:
        status = {
            "error": repr(exc),
            "dependencies": {},
            "signature_stats": {"total": 0, "by_type": {}, "sources": []},
            "rule_files": 0,
            "active_rule_files": 0,
            "rule_definitions": 0,
            "yara_ok": False,
            "hash_ok": False,
            "archive_ok": False,
            "static_ok": False,
            "config": None,
        }

    rules, total_rule_files = [], 0
    try:
        rules, total_rule_files = _av_list_rules()
    except Exception:
        pass

    imports = _av_recent_imports(30)
    tests = _av_recent_tests(15)
    sig = status.get("signature_stats") or {}
    deps = status.get("dependencies") or {}
    config = status.get("config")

    rule_rows = []
    for item in rules:
        state = (
            '<span class="badge success">Ativa</span>'
            if item["active"]
            else '<span class="badge warning">Desativada</span>'
        )
        origin = (
            '<span class="badge success">Admin</span>'
            if item["managed"]
            else '<span class="badge muted-badge">Bundled</span>'
        )
        actions = '<span class="muted">Somente leitura</span>'

        if item["managed"]:
            action = "disable" if item["active"] else "enable"
            action_label = "Desativar" if item["active"] else "Ativar"
            actions = f"""
            <div class="inline-actions">
              <form method="POST" action="{url_for('admin.antivirus_yara_toggle')}">
                <input type="hidden" name="relative" value="{h(item['relative'])}">
                <input type="hidden" name="action" value="{action}">
                <button class="btn btn-small" type="submit">{action_label}</button>
              </form>
              <form method="POST" action="{url_for('admin.antivirus_yara_delete')}"
                    onsubmit="return confirm('Remover esta regra YARA?');">
                <input type="hidden" name="relative" value="{h(item['relative'])}">
                <button class="btn btn-danger btn-small" type="submit">Remover</button>
              </form>
            </div>
            """

        rule_rows.append(
            [
                f"<strong>{h(item['name'])}</strong><br><code>{h(item['relative'])}</code>",
                state,
                origin,
                h(item["rules"]),
                h(human_size(item["size_bytes"])),
                h(item["modified_at"]),
                actions,
            ]
        )

    source_rows = [
        [f"<code>{h(item.get('source'))}</code>", h(item.get("total"))]
        for item in (sig.get("sources") or [])
    ]

    import_rows = []
    for item in imports:
        status_badge = (
            '<span class="badge success">Importado</span>'
            if item["status"] == "completed"
            else '<span class="badge warning">Removido</span>'
            if item["status"] == "removed"
            else '<span class="badge danger">Falhou</span>'
        )

        remove_action = ""
        if (
            item.get("source_tag")
            and item["status"] == "completed"
            and item["asset_type"] == "signature"
        ):
            remove_action = f"""
            <form method="POST" action="{url_for('admin.antivirus_signature_remove')}"
                  onsubmit="return confirm('Remover as assinaturas desta importação?');">
              <input type="hidden" name="import_id" value="{h(item['id'])}">
              <button class="btn btn-danger btn-small" type="submit">Remover da DB</button>
            </form>
            """

        import_rows.append(
            [
                h(item["id"]),
                h(item["asset_type"]),
                h(item["original_filename"] or "-"),
                h(item["format"] or "-"),
                status_badge,
                h(item["items_imported"] or 0),
                h(item["created_at"]),
                remove_action or '<span class="muted">-</span>',
            ]
        )

    test_rows = []
    for item in tests:
        score = float(item.get("score") or 0)
        badge = "danger" if score >= 7.5 else "warning" if score >= 2.5 else "success"
        test_rows.append(
            [
                h(item["id"]),
                h(item["original_filename"]),
                h(item["detected_type"] or "-"),
                f'<span class="badge {badge}">{score:.2f}/10</span>',
                h(f"{float(item.get('confidence') or 0) * 100:.0f}%"),
                h(item["verdict"] or "-"),
                h(f"{float(item.get('duration_ms') or 0):.1f} ms"),
                f'<a class="btn btn-small" href="{url_for("admin.antivirus_test_detail", test_id=item["id"])}">Abrir</a>',
            ]
        )

    dep_html = "".join(
        (
            f'<span class="engine-chip {"ok" if ok else "bad"}">'
            f'<i></i>{h(name)}: {"OK" if ok else "ausente"}</span>'
        )
        for name, ok in deps.items()
    ) or '<span class="muted">Dependências não detectadas.</span>'

    cfg_rows = ""
    if config is not None:
        cfg_rows = f"""
        <tr><th>Rules dir</th><td><code>{h(str(config.rules_dir))}</code></td></tr>
        <tr><th>Signature DB</th><td><code>{h(str(config.signature_db))}</code></td></tr>
        <tr><th>Archive depth</th><td>{h(config.max_archive_depth)}</td></tr>
        <tr><th>Archive files</th><td>{h(config.max_archive_files)}</td></tr>
        <tr><th>Expanded limit</th><td>{h(human_size(config.max_total_expanded_bytes))}</td></tr>
        <tr><th>YARA timeout</th><td>{h(config.yara_timeout_seconds)} s</td></tr>
        """

    html = f"""
    <div class="av-hero card">
      <div>
        <div class="av-kicker">Guardian Antivirus</div>
        <h2>Threat Intelligence Control Center</h2>
        <p class="muted">Gerencie regras YARA, bases de hashes, dependências e testes do motor antimalware local.</p>
      </div>
      <div class="engine-chips">{dep_html}</div>
    </div>

    <div class="stats-grid">
      {stat_card(status.get('rule_definitions', 0), 'Regras YARA ativas')}
      {stat_card(sig.get('total', 0), 'Hashes conhecidos')}
      {stat_card(sig.get('families', 0), 'Famílias identificadas')}
      {stat_card(len(tests), 'Testes recentes')}
    </div>

    <div class="av-engine-grid">
      <div class="card engine-card"><span class="status-dot {'online' if status.get('yara_ok') else 'offline'}"></span><strong>YARA Engine</strong><span>{'Operational' if status.get('yara_ok') else 'Needs attention'}</span></div>
      <div class="card engine-card"><span class="status-dot {'online' if status.get('hash_ok') else 'offline'}"></span><strong>Hash Engine</strong><span>{h(sig.get('total', 0))} signatures</span></div>
      <div class="card engine-card"><span class="status-dot {'online' if status.get('static_ok') else 'offline'}"></span><strong>Static Engine</strong><span>{'Enabled' if status.get('static_ok') else 'Disabled'}</span></div>
      <div class="card engine-card"><span class="status-dot {'online' if status.get('archive_ok') else 'offline'}"></span><strong>Archive Engine</strong><span>{'Enabled' if status.get('archive_ok') else 'Disabled'}</span></div>
    </div>

    <div class="section-grid">
      <div class="card">
        <h2>Enviar regras YARA</h2>
        <p class="muted">As regras são compiladas antes de entrar em produção. Arquivos inválidos são rejeitados.</p>
        <form method="POST" action="{url_for('admin.antivirus_yara_upload')}" enctype="multipart/form-data">
          <div class="field"><label>Regras .yar / .yara</label><input type="file" name="yara_files" accept=".yar,.yara" multiple required></div>
          <button class="btn btn-primary" type="submit">Validar e instalar</button>
        </form>
      </div>

      <div class="card">
        <h2>Importar assinaturas</h2>
        <p class="muted">ClamAV HDB/HSB/MDB/MSB, CVD/CLD com sigtool, ou listas TXT/CSV/JSON de hashes.</p>
        <form method="POST" action="{url_for('admin.antivirus_signature_upload')}" enctype="multipart/form-data">
          <div class="field"><label>Base de assinaturas</label><input type="file" name="signature_files" accept=".hdb,.hsb,.mdb,.msb,.cvd,.cld,.txt,.csv,.json" multiple required></div>
          <button class="btn btn-primary" type="submit">Importar para Hash DB</button>
        </form>
      </div>
    </div>

    <div class="card">
      <h2>Test Scanner</h2>
      <p class="muted">O arquivo é analisado localmente e apagado após o scan. Nenhuma amostra é executada.</p>
      <form method="POST" action="{url_for('admin.antivirus_test_scan')}" enctype="multipart/form-data">
        <div class="field"><label>Arquivo de teste</label><input type="file" name="test_file" required></div>
        <button class="btn btn-success" type="submit">Executar scan local</button>
      </form>
    </div>

    <div class="card">
      <div class="data-head"><div><h2>Regras YARA</h2><p class="muted">{h(total_rule_files)} arquivo(s) encontrados. Regras bundled são somente leitura.</p></div></div>
      {table_html(['Regra / arquivo', 'Estado', 'Origem', 'Rules', 'Tamanho', 'Modificado', 'Ações'], rule_rows, 'Nenhuma regra YARA encontrada.')}
    </div>

    <div class="section-grid">
      <div class="card">
        <h2>Signature Database</h2>
        <div class="stats-grid mini-stats">
          {stat_card(sig.get('by_type', {}).get('sha256', 0), 'SHA-256')}
          {stat_card(sig.get('by_type', {}).get('sha1', 0), 'SHA-1')}
          {stat_card(sig.get('by_type', {}).get('md5', 0), 'MD5')}
          {stat_card(human_size(sig.get('size_bytes', 0)), 'DB size')}
        </div>
        {table_html(['Origem', 'Assinaturas'], source_rows, 'Nenhuma assinatura importada.')}
      </div>

      <div class="card">
        <h2>Configuração do Engine</h2>
        <div class="table-wrap"><table><tbody>{cfg_rows}</tbody></table></div>
      </div>
    </div>

    <div class="card"><h2>Histórico de importações</h2>{table_html(['ID', 'Tipo', 'Arquivo', 'Formato', 'Status', 'Itens', 'Data', 'Ações'], import_rows, 'Nenhuma importação registrada.')}</div>
    <div class="card"><h2>Histórico de testes</h2>{table_html(['ID', 'Arquivo', 'Tipo', 'Score', 'Confiança', 'Veredito', 'Tempo', 'Ação'], test_rows, 'Nenhum teste executado.')}</div>
    """

    css = GLOBAL_PAGE_CSS + """
    .av-hero{display:flex;align-items:center;justify-content:space-between;gap:20px;background:linear-gradient(135deg,rgba(37,99,235,.14),rgba(14,24,41,.96));}
    .av-hero h2{font-size:24px;margin:4px 0 8px}.av-kicker{font-size:10px;font-weight:950;letter-spacing:.13em;text-transform:uppercase;color:#7db2ff}
    .engine-chips{display:flex;flex-wrap:wrap;gap:7px;justify-content:flex-end}.engine-chip{display:inline-flex;align-items:center;gap:7px;padding:7px 9px;border:1px solid var(--border);border-radius:999px;font-size:10px;color:var(--muted)}.engine-chip i,.status-dot{width:8px;height:8px;border-radius:99px;display:inline-block}.engine-chip.ok i,.status-dot.online{background:#22c55e;box-shadow:0 0 0 4px rgba(34,197,94,.08)}.engine-chip.bad i,.status-dot.offline{background:#ef4444;box-shadow:0 0 0 4px rgba(239,68,68,.08)}
    .av-engine-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-bottom:18px}.engine-card{display:grid;grid-template-columns:auto 1fr;align-items:center;gap:5px 10px;margin:0}.engine-card strong{font-size:14px}.engine-card>span:last-child{grid-column:2;color:var(--muted);font-size:11px}.mini-stats{grid-template-columns:repeat(4,minmax(0,1fr));}.mini-stats .stat-card{min-height:88px;padding:13px}.mini-stats .stat-value{font-size:21px}
    .data-head{display:flex;justify-content:space-between;align-items:flex-start;gap:14px}.av-tree-node{padding:9px 0 9px 14px;border-left:1px solid var(--border);margin-left:6px}.av-tree-node.depth-0{border-left:0;margin-left:0;padding-left:0}
    @media(max-width:1100px){.av-engine-grid{grid-template-columns:1fr 1fr}.av-hero{align-items:flex-start;flex-direction:column}.engine-chips{justify-content:flex-start}.mini-stats{grid-template-columns:1fr 1fr}}
    @media(max-width:650px){.av-engine-grid{grid-template-columns:1fr}.mini-stats{grid-template-columns:1fr}}
    """

    return render_admin(
        title="Antivírus",
        active="antivirus",
        page_title="Guardian Antivirus",
        page_subtitle="Gerencie inteligência local, regras YARA, assinaturas e testes do motor antimalware.",
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": "Antivírus", "url": None},
        ],
        page_html=html,
        page_css=css,
        page_js=GLOBAL_PAGE_JS,
    )

# ==========================================================
# PÁGINAS
# ==========================================================

def build_dashboard_page():
    stats = get_dashboard_stats()
    samples = recent_training_samples(8)
    scans = recent_scans(8)

    sample_rows = []

    for item in samples:
        sample_rows.append([
            h(item["id"]),
            label_badge(item["label"]),
            h(item["source_type"]),
            h(item["source_name"] or "-"),
            h(item["created_at"]),
        ])

    scan_rows = []

    for scan in scans:
        scan_rows.append([
            h(scan["id"]),
            h(scan["domain"]),
            h(scan["total_pages"]),
            label_badge(scan["label"]),
            h(scan["created_at"]),
        ])

    html = f"""
    <div class="stats-grid">
        {stat_card(stats["emails"], "E-mails")}
        {stat_card(stats["samples"], "Amostras")}
        {stat_card(stats["links"], "Links")}
        {stat_card(stats["scans"], "Crawls")}
        {stat_card(stats["pdfs"], "PDFs")}
        {stat_card(stats["images"], "Imagens")}
        {stat_card(stats["pages"], "Páginas coletadas")}
        {stat_card(stats["logs"], "Eventos")}
    </div>

    <div class="section-grid">
        <div class="card">
            <h2>Últimas amostras</h2>
            <p class="muted">Dados adicionados manualmente ou extraídos de e-mails.</p>
            {table_html(["ID", "Label", "Tipo", "Nome", "Criado em"], sample_rows, "Nenhuma amostra ainda.")}
        </div>

        <div class="card">
            <h2>Últimos crawls</h2>
            <p class="muted">Websites coletados a partir de links e do crawler manual.</p>
            {table_html(["ID", "Domínio", "Páginas", "Label", "Criado em"], scan_rows, "Nenhum crawl ainda.")}
        </div>
    </div>
    """

    return render_admin(
        title="Dashboard",
        active="dashboard",
        page_title="Dashboard",
        page_subtitle="Visão geral dos dados coletados pelo Guardian.",
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": "Dashboard", "url": None},
        ],
        actions=[
            {"label": "Adicionar dados", "url": url_for("admin.training"), "type": "primary"},
            {"label": "Executar crawler", "url": url_for("admin.crawler"), "type": "success"},
        ],
        page_html=html,
        page_css=GLOBAL_PAGE_CSS,
        page_js=GLOBAL_PAGE_JS,
    )


def build_training_page():
    html = """
    <div class="training-layout" data-tabs>
        <div class="card training-menu">
            <button class="btn btn-primary tab-button active" data-tab-target="#tab-email">E-mail completo</button>
            <button class="btn tab-button" data-tab-target="#tab-text">Texto</button>
            <button class="btn tab-button" data-tab-target="#tab-link">Link + Crawler</button>
            <button class="btn tab-button" data-tab-target="#tab-domain">Domínio</button>
            <button class="btn tab-button" data-tab-target="#tab-pdf">PDF</button>
            <button class="btn tab-button" data-tab-target="#tab-image">Imagem</button>
        </div>

        <div>
            <div id="tab-email" class="tab-panel active">
                <div class="card">
                    <h2>Adicionar e-mail completo</h2>
                    <p class="muted">
                        Envie um arquivo .eml. O Guardian extrai corpo, links, PDFs, imagens,
                        hashes e também pode executar crawling automático dos links encontrados.
                    </p>

                    <form method="POST" action="/admin/training/email" enctype="multipart/form-data">
                        <div class="form-grid">
                            <div class="field">
                                <label>Label</label>
                                <select name="label" required>
                                    <option value="scam">Golpe</option>
                                    <option value="legitimate">Legítimo</option>
                                    <option value="unknown">Desconhecido</option>
                                </select>
                            </div>

                            <div class="field">
                                <label>Páginas por link</label>
                                <input name="max_pages" type="number" min="1" max="20" value="3">
                            </div>
                        </div>

                        <div class="field">
                            <label>Arquivo .eml</label>
                            <input type="file" name="email_file" accept=".eml,message/rfc822" required>
                        </div>

                        <div class="field">
                            <label>Observações</label>
                            <input name="notes" placeholder="Ex: phishing recebido por usuário, campanha de boleto falso...">
                        </div>

                        <label>
                            <input type="checkbox" name="analyze_websites" checked style="width:auto;">
                            Executar crawler nos links encontrados
                        </label>

                        <br><br>

                        <button class="btn btn-primary" type="submit">Processar e-mail</button>
                    </form>
                </div>
            </div>

            <div id="tab-text" class="tab-panel">
                <div class="card">
                    <h2>Adicionar texto</h2>
                    <p class="muted">Use para salvar corpo de e-mail, SMS, mensagem ou texto suspeito.</p>

                    <form method="POST" action="/admin/training/text">
                        <div class="form-grid">
                            <div class="field">
                                <label>Label</label>
                                <select name="label" required>
                                    <option value="scam">Golpe</option>
                                    <option value="legitimate">Legítimo</option>
                                    <option value="unknown">Desconhecido</option>
                                </select>
                            </div>

                            <div class="field">
                                <label>Observações</label>
                                <input name="notes" placeholder="Ex: golpe de PIX, mensagem real de banco...">
                            </div>
                        </div>

                        <div class="field">
                            <label>Texto</label>
                            <textarea name="text" required placeholder="Cole aqui o texto..."></textarea>
                        </div>

                        <button class="btn btn-primary" type="submit">Salvar texto</button>
                    </form>
                </div>
            </div>

            <div id="tab-link" class="tab-panel">
                <div class="card">
                    <h2>Adicionar link e executar crawler</h2>
                    <p class="muted">
                        O Guardian salva a URL, domínio, reputação e coleta páginas, headers, SSL,
                        favicon, links internos, imagens e PDFs encontrados no site.
                    </p>

                    <form method="POST" action="/admin/training/link">
                        <div class="form-grid">
                            <div class="field">
                                <label>Label</label>
                                <select name="label" required>
                                    <option value="scam">Golpe</option>
                                    <option value="legitimate">Legítimo</option>
                                    <option value="unknown">Desconhecido</option>
                                </select>
                            </div>

                            <div class="field">
                                <label>Páginas para coletar</label>
                                <input name="max_pages" type="number" min="1" max="30" value="5">
                            </div>
                        </div>

                        <div class="field">
                            <label>URL</label>
                            <input name="url" required placeholder="https://exemplo.com">
                        </div>

                        <div class="field">
                            <label>Observações</label>
                            <input name="notes" placeholder="Ex: domínio oficial, phishing, link recebido em e-mail...">
                        </div>

                        <label>
                            <input type="checkbox" name="do_crawl" checked style="width:auto;">
                            Executar crawling automaticamente
                        </label>

                        <br><br>

                        <button class="btn btn-primary" type="submit">Salvar e analisar link</button>
                    </form>
                </div>
            </div>

            <div id="tab-domain" class="tab-panel">
                <div class="card">
                    <h2>Adicionar domínio</h2>

                    <form method="POST" action="/admin/training/domain">
                        <div class="form-grid">
                            <div class="field">
                                <label>Label</label>
                                <select name="label" required>
                                    <option value="scam">Golpe</option>
                                    <option value="legitimate">Legítimo</option>
                                    <option value="unknown">Desconhecido</option>
                                </select>
                            </div>

                            <div class="field">
                                <label>Domínio</label>
                                <input name="domain" required placeholder="nubank.com.br">
                            </div>
                        </div>

                        <div class="field">
                            <label>Observações</label>
                            <input name="notes" placeholder="Fonte, motivo ou contexto...">
                        </div>

                        <button class="btn btn-primary" type="submit">Salvar domínio</button>
                    </form>
                </div>
            </div>

            <div id="tab-pdf" class="tab-panel">
                <div class="card">
                    <h2>Adicionar PDF</h2>

                    <form method="POST" action="/admin/training/pdf" enctype="multipart/form-data">
                        <div class="form-grid">
                            <div class="field">
                                <label>Label</label>
                                <select name="label" required>
                                    <option value="scam">Golpe</option>
                                    <option value="legitimate">Legítimo</option>
                                    <option value="unknown">Desconhecido</option>
                                </select>
                            </div>

                            <div class="field">
                                <label>PDF</label>
                                <input type="file" name="pdf" accept="application/pdf" required>
                            </div>
                        </div>

                        <div class="field">
                            <label>Observações</label>
                            <input name="notes" placeholder="Ex: boleto falso, contrato real...">
                        </div>

                        <button class="btn btn-primary" type="submit">Salvar PDF</button>
                    </form>
                </div>
            </div>

            <div id="tab-image" class="tab-panel">
                <div class="card">
                    <h2>Adicionar imagem</h2>

                    <form method="POST" action="/admin/training/image" enctype="multipart/form-data">
                        <div class="form-grid">
                            <div class="field">
                                <label>Label</label>
                                <select name="label" required>
                                    <option value="scam">Golpe</option>
                                    <option value="legitimate">Legítimo</option>
                                    <option value="unknown">Desconhecido</option>
                                </select>
                            </div>

                            <div class="field">
                                <label>Imagem</label>
                                <input type="file" name="image" accept="image/*" required>
                            </div>
                        </div>

                        <div class="field">
                            <label>Observações</label>
                            <input name="notes" placeholder="Ex: print de golpe, logo oficial...">
                        </div>

                        <button class="btn btn-primary" type="submit">Salvar imagem</button>
                    </form>
                </div>
            </div>
        </div>
    </div>
    """

    return render_admin(
        title="Treinamento",
        active="training",
        page_title="Treinamento",
        page_subtitle="Adicione evidências e execute coleta automática.",
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": "Treinamento", "url": None},
        ],
        page_html=html,
        page_css=GLOBAL_PAGE_CSS,
        page_js=GLOBAL_PAGE_JS,
    )


def build_review_page():
    status = request.args.get("status", "pending")
    label = request.args.get("label", "all")
    source_type = request.args.get("type", "all")
    q = request.args.get("q", "").strip()

    samples = review_samples(status=status, label=label, source_type=source_type, q=q, limit=150)
    quality = dataset_quality_stats()

    cards = ""
    for item in samples:
        preview = sample_preview(item["id"])
        cards += f"""
        <div class="review-card">
            <div>
                <div class="review-title">#{h(item['id'])} · {h(item['source_type'])} · {h(item['source_name'] or '-')}</div>
                <div class="review-meta">
                    {label_badge(item['label'])}
                    {review_badge(item['review_status'])}
                    {bool_badge(item['use_for_training'], 'Usar no treino', 'Não treinar')}
                    <span class="badge muted-badge">Qualidade: {h(item['quality_score'])}</span>
                </div>
                <div class="review-preview">{h(preview)}</div>
                <p class="muted">{h(item['notes'] or '')}</p>
            </div>
            <div class="review-actions">
                <a class="btn btn-small" href="{url_for('admin.review_detail', sample_id=item['id'])}">Ver detalhes</a>
                <form method="POST" action="{url_for('admin.review_action')}">
                    <input type="hidden" name="sample_id" value="{h(item['id'])}">
                    <input type="hidden" name="label" value="scam">
                    <input type="hidden" name="review_status" value="approved">
                    <button class="btn btn-danger btn-small" type="submit">Aprovar golpe</button>
                </form>
                <form method="POST" action="{url_for('admin.review_action')}">
                    <input type="hidden" name="sample_id" value="{h(item['id'])}">
                    <input type="hidden" name="label" value="legitimate">
                    <input type="hidden" name="review_status" value="approved">
                    <button class="btn btn-small" type="submit">Aprovar legítimo</button>
                </form>
            </div>
        </div>
        """

    if not cards:
        cards = """
        <div class="empty-state">
            <h2>Nenhuma amostra encontrada.</h2>
            <p>Altere os filtros ou adicione novos dados na área de treinamento.</p>
        </div>
        """

    html = f"""
    <div class="stats-grid">
        {stat_card(quality['pending'], "Pendentes")}
        {stat_card(quality['approved'], "Aprovadas")}
        {stat_card(quality['scam'], "Golpes aprovados")}
        {stat_card(quality['legitimate'], "Legítimos aprovados")}
    </div>

    <div class="card">
        <h2>Fila de revisão</h2>
        <p class="muted">Revise as amostras antes de usar no treinamento. Esta é a ponte entre coleta e IA.</p>

        <form method="GET" class="form-grid">
            <div class="field">
                <label>Buscar</label>
                <input name="q" value="{h(q)}" placeholder="Nome, nota, fonte...">
            </div>
            <div class="field">
                <label>Status</label>
                <select name="status">
                    <option value="pending" {'selected' if status == 'pending' else ''}>Pendentes</option>
                    <option value="approved" {'selected' if status == 'approved' else ''}>Aprovadas</option>
                    <option value="rejected" {'selected' if status == 'rejected' else ''}>Rejeitadas</option>
                    <option value="ignored" {'selected' if status == 'ignored' else ''}>Ignoradas</option>
                    <option value="all" {'selected' if status == 'all' else ''}>Todos</option>
                </select>
            </div>
            <div class="field">
                <label>Label</label>
                <select name="label">
                    <option value="all" {'selected' if label == 'all' else ''}>Todos</option>
                    <option value="scam" {'selected' if label == 'scam' else ''}>Golpe</option>
                    <option value="legitimate" {'selected' if label == 'legitimate' else ''}>Legítimo</option>
                    <option value="unknown" {'selected' if label == 'unknown' else ''}>Desconhecido</option>
                </select>
            </div>
            <div class="field">
                <label>Tipo</label>
                <select name="type">
                    <option value="all" {'selected' if source_type == 'all' else ''}>Todos</option>
                    <option value="text" {'selected' if source_type == 'text' else ''}>Texto</option>
                    <option value="email" {'selected' if source_type == 'email' else ''}>E-mail</option>
                    <option value="link" {'selected' if source_type == 'link' else ''}>Link</option>
                    <option value="domain" {'selected' if source_type == 'domain' else ''}>Domínio</option>
                    <option value="pdf" {'selected' if source_type == 'pdf' else ''}>PDF</option>
                    <option value="image" {'selected' if source_type == 'image' else ''}>Imagem</option>
                    <option value="website" {'selected' if source_type == 'website' else ''}>Website</option>
                </select>
            </div>
            <div class="field" style="align-self:end;"><button class="btn btn-primary" type="submit">Filtrar</button></div>
        </form>
    </div>

    <div>{cards}</div>
    """

    return render_admin(
        title="Review",
        active="review",
        page_title="Review de Dataset",
        page_subtitle="Aprove, corrija ou ignore amostras antes do treinamento.",
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": "Review", "url": None},
        ],
        actions=[
            {"label": "Adicionar dados", "url": url_for("admin.training"), "type": "primary"},
            {"label": "Dataset aprovado", "url": url_for("admin.datasets_page"), "type": "success"},
        ],
        page_html=html,
        page_css=GLOBAL_PAGE_CSS,
        page_js=GLOBAL_PAGE_JS,
    )


def render_sample_detail_tables(details):
    text_blocks = ""
    for text in details["texts"]:
        body = h(text.get("text") or "")
        text_blocks += f"""
        <div class="card">
            <h2>Texto #{h(text['id'])} · {h(text.get('text_type'))}</h2>
            <div class="code-box">{body}</div>
        </div>
        """

    pdf_text_blocks = ""
    for pdf in details["pdfs"]:
        if pdf.get("extracted_text"):
            pdf_text_blocks += f"""
            <div class="card">
                <h2>Texto extraído do PDF: {h(pdf.get('filename'))}</h2>
                <div class="code-box">{h(pdf.get('extracted_text'))}</div>
            </div>
            """

    email_rows = [[h(row.get("id")), h(row.get("sender") or "-"), h(row.get("subject") or "-"), bool_badge(row.get("has_pdf")), bool_badge(row.get("has_image")), bool_badge(row.get("has_link"))] for row in details["emails"]]
    link_rows = [[h(row.get("id")), f"<code>{h(row.get('url'))}</code>", f"<code>{h(row.get('final_url') or '-')}</code>", h(row.get("domain") or "-"), label_badge(row.get("label")), h(row.get("status_code") or "-")] for row in details["links"]]
    domain_rows = [[h(row.get("domain")), label_badge(row.get("label")), bool_badge(row.get("is_verified"), "Verificado", "Não verificado"), h(row.get("source") or "-")] for row in details["domains"]]
    pdf_rows = [[h(row.get("id")), h(row.get("filename")), h(row.get("sha256") or "-"), h(row.get("size_bytes") or "-"), bool_badge(bool(row.get("extracted_text")), "Com texto", "Sem texto")] for row in details["pdfs"]]
    image_rows = [[h(row.get("id")), h(row.get("filename")), h(row.get("sha256") or "-"), h(row.get("size_bytes") or "-"), label_badge(row.get("label"))] for row in details["images"]]
    scan_rows = [[h(row.get("id")), h(row.get("domain")), h(row.get("total_pages")), label_badge(row.get("label")), f'<a class="btn btn-small" href="{url_for("admin.crawler_scan_detail", scan_id=row["id"])}">Abrir scan</a>'] for row in details["scans"]]

    return f"""
    {text_blocks}
    {pdf_text_blocks}
    <div class="detail-grid">
        <div class="card"><h2>E-mails</h2>{table_html(["ID", "Remetente", "Assunto", "PDF", "Imagem", "Link"], email_rows, "Nenhum e-mail vinculado.")}</div>
        <div class="card"><h2>Domínios</h2>{table_html(["Domínio", "Label", "Verificado", "Fonte"], domain_rows, "Nenhum domínio vinculado.")}</div>
    </div>
    <div class="card"><h2>Links</h2>{table_html(["ID", "URL", "Final", "Domínio", "Label", "Status"], link_rows, "Nenhum link vinculado.")}</div>
    <div class="detail-grid">
        <div class="card"><h2>PDFs</h2>{table_html(["ID", "Arquivo", "SHA256", "Tamanho", "Texto"], pdf_rows, "Nenhum PDF vinculado.")}</div>
        <div class="card"><h2>Imagens</h2>{table_html(["ID", "Arquivo", "SHA256", "Tamanho", "Label"], image_rows, "Nenhuma imagem vinculada.")}</div>
    </div>
    <div class="card"><h2>Crawls</h2>{table_html(["ID", "Domínio", "Páginas", "Label", "Ação"], scan_rows, "Nenhum crawl vinculado.")}</div>
    """


def build_review_detail_page(sample_id):
    details = get_sample_details(sample_id)
    sample = details["sample"]
    if not sample:
        flash("Amostra não encontrada.", "error")
        return redirect(url_for("admin.review_page"))

    html = f"""
    <div class="card">
        <h2>Amostra #{h(sample['id'])}</h2>
        <p class="muted">Revise evidências, corrija a label e decida se este item entra no treinamento.</p>
        <div class="table-wrap"><table class="kv-table"><tbody>
            <tr><th>Tipo</th><td>{h(sample['source_type'])}</td></tr>
            <tr><th>Nome/Fonte</th><td>{h(sample['source_name'] or '-')}</td></tr>
            <tr><th>Label atual</th><td>{label_badge(sample['label'])}</td></tr>
            <tr><th>Status</th><td>{review_badge(sample['review_status'])}</td></tr>
            <tr><th>Usar no treino</th><td>{bool_badge(sample['use_for_training'])}</td></tr>
            <tr><th>Qualidade</th><td>{h(sample['quality_score'])}</td></tr>
            <tr><th>Notas</th><td>{h(sample['notes'] or '-')}</td></tr>
            <tr><th>Notas do review</th><td>{h(sample['reviewer_notes'] or '-')}</td></tr>
            <tr><th>Criado em</th><td>{h(sample['created_at'])}</td></tr>
            <tr><th>Revisado em</th><td>{h(sample['reviewed_at'] or '-')}</td></tr>
        </tbody></table></div>
    </div>

    <div class="card">
        <h2>Decisão de review</h2>
        <form method="POST" action="{url_for('admin.review_action')}">
            <input type="hidden" name="sample_id" value="{h(sample['id'])}">
            <div class="form-grid">
                <div class="field"><label>Label final</label><select name="label" required>
                    <option value="scam" {'selected' if sample['label'] == 'scam' else ''}>Golpe</option>
                    <option value="legitimate" {'selected' if sample['label'] == 'legitimate' else ''}>Legítimo</option>
                    <option value="unknown" {'selected' if sample['label'] == 'unknown' else ''}>Desconhecido</option>
                </select></div>
                <div class="field"><label>Status</label><select name="review_status" required>
                    <option value="approved" {'selected' if sample['review_status'] == 'approved' else ''}>Aprovado</option>
                    <option value="pending" {'selected' if sample['review_status'] == 'pending' else ''}>Pendente</option>
                    <option value="rejected" {'selected' if sample['review_status'] == 'rejected' else ''}>Rejeitado</option>
                    <option value="ignored" {'selected' if sample['review_status'] == 'ignored' else ''}>Ignorado</option>
                </select></div>
            </div>
            <div class="form-grid">
                <div class="field"><label>Qualidade</label><input name="quality_score" type="number" min="0" max="1" step="0.1" value="{h(sample['quality_score'])}"></div>
                <div class="field"><label>Uso</label><select name="use_for_training"><option value="1" {'selected' if sample['use_for_training'] else ''}>Usar no treinamento</option><option value="0" {'selected' if not sample['use_for_training'] else ''}>Não usar no treinamento</option></select></div>
            </div>
            <div class="field"><label>Notas do revisor</label><textarea name="reviewer_notes">{h(sample['reviewer_notes'] or '')}</textarea></div>
            <label><input type="checkbox" name="update_reputation" checked style="width:auto;"> Atualizar reputação de domínios, URLs e hashes</label><br><br>
            <button class="btn btn-primary" type="submit">Salvar revisão</button>
        </form>
    </div>
    {render_sample_detail_tables(details)}
    """

    return render_admin(
        title=f"Review #{sample_id}",
        active="review",
        page_title=f"Review da amostra #{sample_id}",
        page_subtitle="Detalhes completos da amostra e decisão de curadoria.",
        breadcrumbs=[{"label": "Admin", "url": url_for("admin.dashboard")}, {"label": "Review", "url": url_for("admin.review_page")}, {"label": f"#{sample_id}", "url": None}],
        actions=[{"label": "Voltar ao review", "url": url_for("admin.review_page"), "type": "primary"}],
        page_html=html,
        page_css=GLOBAL_PAGE_CSS,
        page_js=GLOBAL_PAGE_JS,
    )


def build_datasets_page():
    quality = dataset_quality_stats()
    samples = review_samples(status="approved", label="all", source_type="all", q="", limit=200)

    rows = []
    for item in samples:
        if not item.get("use_for_training"):
            continue
        rows.append([
            h(item["id"]),
            label_badge(item["label"]),
            h(item["source_type"]),
            h(item["source_name"] or "-"),
            review_badge(item["review_status"]),
            bool_badge(item["use_for_training"]),
            h(item["quality_score"]),
            f'<a class="btn btn-small" href="{url_for("admin.review_detail", sample_id=item["id"])}">Detalhes</a>',
        ])

    warning = ""
    if quality["scam"] and quality["legitimate"]:
        if quality["scam"] > quality["legitimate"] * 3 or quality["legitimate"] > quality["scam"] * 3:
            warning = "<p class='muted'>⚠️ O dataset aprovado parece desbalanceado. Tente adicionar mais exemplos da classe menor.</p>"

    html = f"""
    <div class="stats-grid">
        {stat_card(quality['approved'], "Aprovadas para treino")}
        {stat_card(quality['scam'], "Golpes")}
        {stat_card(quality['legitimate'], "Legítimos")}
        {stat_card(quality['pending'], "Pendentes")}
        {stat_card(count_table('training_texts'), "Textos")}
        {stat_card(count_table('training_pdfs'), "PDFs")}
        {stat_card(count_table('training_links'), "Links")}
        {stat_card(quality['pdfs_without_text'], "PDFs sem texto")}
    </div>

    <div class="card">
        <h2>Qualidade do dataset</h2>
        <p class="muted">Esta tela mostra as amostras aprovadas e marcadas para uso no treinamento.</p>
        {warning}
    </div>

    <div class="card">
        <h2>Dataset aprovado</h2>
        {table_html(["ID", "Label", "Tipo", "Nome", "Review", "Treino", "Qualidade", "Ação"], rows, "Nenhuma amostra aprovada para treino.")}
    </div>
    """

    return render_admin(
        title="Datasets",
        active="datasets",
        page_title="Datasets",
        page_subtitle="Dados aprovados para treinamento e análise de qualidade.",
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": "Datasets", "url": None},
        ],
        actions=[
            {"label": "Review", "url": url_for("admin.review_page"), "type": "primary"},
            {"label": "Treinar modelo", "url": url_for("admin.models"), "type": "success"},
        ],
        page_html=html,
        page_css=GLOBAL_PAGE_CSS,
        page_js=GLOBAL_PAGE_JS,
    )


def build_crawler_page():
    scans = recent_scans(40)
    rows = []

    for scan in scans:
        asset_count = scalar("SELECT COUNT(*) FROM admin_crawler_assets WHERE scan_id = ?", (scan["id"],))
        rows.append([
            h(scan["id"]),
            h(scan["domain"]),
            f"<code>{h(scan['start_url'])}</code>",
            h(scan["total_pages"]),
            h(asset_count),
            label_badge(scan["label"]),
            h(scan["created_at"]),
            f'<a class="btn btn-small" href="{url_for("admin.crawler_scan_detail", scan_id=scan["id"])}">Detalhes</a>',
        ])

    html = f"""
    <div class="card">
        <h2>Executar crawler manual</h2>
        <p class="muted">Colete informações técnicas de um site: headers, SSL, favicon, links internos, imagens, PDFs e diretórios.</p>
        <form method="POST" action="/admin/crawler/run">
            <div class="form-grid">
                <div class="field">
                    <label>Label inicial</label>
                    <select name="label" required>
                        <option value="unknown">Desconhecido</option>
                        <option value="scam">Golpe</option>
                        <option value="legitimate">Legítimo</option>
                    </select>
                </div>
                <div class="field">
                    <label>Máximo de páginas</label>
                    <input name="max_pages" type="number" min="1" max="50" value="10">
                </div>
            </div>
            <div class="field"><label>URL</label><input name="url" required placeholder="https://exemplo.com"></div>
            <div class="field"><label>Observações</label><input name="notes" placeholder="Motivo do crawl, fonte ou contexto..."></div>
            <button class="btn btn-primary" type="submit">Iniciar crawler</button>
        </form>
    </div>

    <div class="card">
        <h2>Crawls recentes</h2>
        {table_html(["ID", "Domínio", "URL", "Páginas", "Assets", "Label", "Criado em", "Ação"], rows)}
    </div>
    """

    return render_admin(
        title="Web Crawler",
        active="crawler",
        page_title="Web Crawler",
        page_subtitle="Coleta manual e automática de websites.",
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": "Web Crawler", "url": None},
        ],
        page_html=html,
        page_css=GLOBAL_PAGE_CSS,
        page_js=GLOBAL_PAGE_JS,
    )


def build_crawler_scan_detail_page(scan_id):
    scan = get_scan(scan_id)
    if not scan:
        flash("Scan não encontrado.", "error")
        return redirect(url_for("admin.crawler"))

    pages = get_scan_pages(scan_id)
    assets = get_scan_assets(scan_id)
    directories = get_scan_directories(scan_id)

    page_rows = []
    for page in pages:
        ssl_data = json_loads_safe(page.get("ssl_json"), {})
        page_rows.append([
            h(page.get("id")),
            f"<code>{h(page.get('final_url') or page.get('url'))}</code>",
            h(page.get("status_code") or "-"),
            h(page.get("title") or "-"),
            h(page.get("server") or "-"),
            bool_badge(bool(ssl_data.get("has_ssl")), "SSL", "Sem SSL"),
            h(page.get("error") or "-"),
        ])

    asset_rows = [[h(asset.get("asset_type")), h(asset.get("domain") or "-"), f"<code>{h(asset.get('url'))}</code>", h(asset.get("created_at"))] for asset in assets]
    dir_rows = [[h(item.get("path")), h(item.get("created_at"))] for item in directories]

    first_page_json = "{}"
    if pages:
        first = pages[0]
        first_page_json = pretty_json({
            "headers": json_loads_safe(first.get("headers_json"), {}),
            "ssl": json_loads_safe(first.get("ssl_json"), {}),
            "favicon": json_loads_safe(first.get("favicon_json"), {}),
            "links": json_loads_safe(first.get("links_json"), []),
        })

    html = f"""
    <div class="stats-grid">
        {stat_card(scan['total_pages'], "Páginas")}
        {stat_card(len(assets), "Assets")}
        {stat_card(len(directories), "Diretórios")}
        {stat_card(scan['domain'], "Domínio")}
    </div>

    <div class="card">
        <h2>Scan #{h(scan['id'])}</h2>
        <div class="table-wrap"><table class="kv-table"><tbody>
            <tr><th>URL inicial</th><td><code>{h(scan['start_url'])}</code></td></tr>
            <tr><th>Domínio</th><td>{h(scan['domain'])}</td></tr>
            <tr><th>Label</th><td>{label_badge(scan['label'])}</td></tr>
            <tr><th>Amostra</th><td><a href="{url_for('admin.review_detail', sample_id=scan['sample_id'])}">#{h(scan['sample_id'])}</a></td></tr>
            <tr><th>Criado em</th><td>{h(scan['created_at'])}</td></tr>
        </tbody></table></div>
    </div>

    <div class="card"><h2>Páginas coletadas</h2>{table_html(["ID", "URL", "Status", "Título", "Servidor", "SSL", "Erro"], page_rows, "Nenhuma página coletada.")}</div>
    <div class="detail-grid">
        <div class="card"><h2>Assets encontrados</h2>{table_html(["Tipo", "Domínio", "URL", "Criado em"], asset_rows, "Nenhum asset encontrado.")}</div>
        <div class="card"><h2>Diretórios</h2>{table_html(["Path", "Criado em"], dir_rows, "Nenhum diretório encontrado.")}</div>
    </div>
    <div class="card"><h2>JSON da primeira página</h2><div class="code-box">{h(first_page_json)}</div></div>
    """

    return render_admin(
        title=f"Crawler #{scan_id}",
        active="crawler",
        page_title=f"Detalhes do Crawler #{scan_id}",
        page_subtitle="Evidências técnicas coletadas pelo crawler.",
        breadcrumbs=[{"label": "Admin", "url": url_for("admin.dashboard")}, {"label": "Crawler", "url": url_for("admin.crawler")}, {"label": f"#{scan_id}", "url": None}],
        actions=[{"label": "Voltar ao crawler", "url": url_for("admin.crawler"), "type": "primary"}],
        page_html=html,
        page_css=GLOBAL_PAGE_CSS,
        page_js=GLOBAL_PAGE_JS,
    )

def build_emails_page():
    rows = fetch_all("""
    SELECT
        id,
        sample_id,
        sender,
        subject,
        has_pdf,
        has_image,
        has_link,
        created_at
    FROM training_emails
    ORDER BY id DESC
    LIMIT 100
    """)

    table_rows = []

    for row in rows:
        table_rows.append([
            h(row["id"]),
            h(row["sample_id"]),
            h(row["sender"] or "-"),
            h(row["subject"] or "-"),
            "Sim" if row["has_pdf"] else "Não",
            "Sim" if row["has_image"] else "Não",
            "Sim" if row["has_link"] else "Não",
            h(row["created_at"]),
        ])

    html = f"""
    <div class="card">
        <h2>E-mails processados</h2>
        <p class="muted">
            E-mails enviados manualmente no admin para extração de corpo, links, PDFs e imagens.
        </p>

        {table_html(["ID", "Sample", "Remetente", "Assunto", "PDF", "Imagem", "Link", "Criado em"], table_rows)}
    </div>
    """

    return render_admin(
        title="Emails",
        active="emails",
        page_title="Emails",
        page_subtitle="Histórico de e-mails processados pelo admin.",
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": "Emails", "url": None},
        ],
        page_html=html,
        page_css=GLOBAL_PAGE_CSS,
        page_js=GLOBAL_PAGE_JS,
    )


def build_reputation_page():
    domains = fetch_all("""
    SELECT domain, label, risk_score, confidence, source, updated_at
    FROM reputation_domains
    ORDER BY id DESC
    LIMIT 80
    """)

    urls = fetch_all("""
    SELECT url, domain, label, risk_score, confidence, source, updated_at
    FROM reputation_urls
    ORDER BY id DESC
    LIMIT 80
    """)

    domain_rows = []

    for row in domains:
        domain_rows.append([
            h(row["domain"]),
            label_badge(row["label"]),
            h(row["risk_score"]),
            h(row["confidence"]),
            h(row["source"]),
            h(row["updated_at"]),
        ])

    url_rows = []

    for row in urls:
        url_rows.append([
            f"<code>{h(row['url'])}</code>",
            h(row["domain"]),
            label_badge(row["label"]),
            h(row["risk_score"]),
            h(row["confidence"]),
            h(row["source"]),
        ])

    html = f"""
    <div class="card">
        <h2>Adicionar reputação manual</h2>

        <form method="POST" action="/admin/reputation/domain">
            <div class="form-grid">
                <div class="field">
                    <label>Domínio</label>
                    <input name="domain" required placeholder="exemplo.com">
                </div>

                <div class="field">
                    <label>Label</label>
                    <select name="label" required>
                        <option value="scam">Golpe</option>
                        <option value="legitimate">Legítimo</option>
                        <option value="unknown">Desconhecido</option>
                    </select>
                </div>
            </div>

            <div class="field">
                <label>Observações</label>
                <input name="notes" placeholder="Fonte ou motivo...">
            </div>

            <button class="btn btn-primary" type="submit">Salvar reputação</button>
        </form>
    </div>

    <div class="section-grid">
        <div class="card">
            <h2>Domínios conhecidos</h2>
            {table_html(["Domínio", "Label", "Risco", "Confiança", "Fonte", "Atualizado"], domain_rows)}
        </div>

        <div class="card">
            <h2>URLs conhecidas</h2>
            {table_html(["URL", "Domínio", "Label", "Risco", "Confiança", "Fonte"], url_rows)}
        </div>
    </div>
    """

    return render_admin(
        title="Reputação",
        active="reputation",
        page_title="Reputação",
        page_subtitle="Base de domínios, URLs, imagens e arquivos conhecidos.",
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": "Reputação", "url": None},
        ],
        page_html=html,
        page_css=GLOBAL_PAGE_CSS,
        page_js=GLOBAL_PAGE_JS,
    )


def build_reports_page():
    rows = fetch_all("""
    SELECT id, email_id, public_code, title, summary, created_at
    FROM guardian_reports
    ORDER BY id DESC
    LIMIT 100
    """)

    table_rows = []

    for row in rows:
        table_rows.append([
            h(row["id"]),
            h(row["email_id"]),
            h(row["public_code"]),
            h(row["title"]),
            h(row["summary"]),
            h(row["created_at"]),
        ])

    html = f"""
    <div class="card">
        <h2>Reports gerados</h2>
        <p class="muted">
            Relatórios completos gerados pelo Guardian para usuários.
        </p>

        {table_html(["ID", "Email", "Código", "Título", "Resumo", "Criado em"], table_rows)}
    </div>
    """

    return render_admin(
        title="Reports",
        active="reports",
        page_title="Reports",
        page_subtitle="Relatórios de análise do Guardian.",
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": "Reports", "url": None},
        ],
        page_html=html,
        page_css=GLOBAL_PAGE_CSS,
        page_js=GLOBAL_PAGE_JS,
    )


def build_analyses_page():
    rows = fetch_all("""
    SELECT id, email_id, risk_score, confidence_score, classification, created_at
    FROM guardian_analysis
    ORDER BY id DESC
    LIMIT 100
    """)

    table_rows = []

    for row in rows:
        table_rows.append([
            h(row["id"]),
            h(row["email_id"]),
            h(row["risk_score"]),
            h(row["confidence_score"]),
            h(row["classification"]),
            h(row["created_at"]),
        ])

    html = f"""
    <div class="card">
        <h2>Análises</h2>
        <p class="muted">
            Resultado das análises feitas nos e-mails recebidos pelo Guardian.
        </p>

        {table_html(["ID", "Email", "Risco", "Confiança", "Classificação", "Criado em"], table_rows)}
    </div>
    """

    return render_admin(
        title="Análises",
        active="analyses",
        page_title="Análises",
        page_subtitle="Scores e classificações salvas pelo sistema.",
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": "Análises", "url": None},
        ],
        page_html=html,
        page_css=GLOBAL_PAGE_CSS,
        page_js=GLOBAL_PAGE_JS,
    )


def build_campaigns_page():
    rows = fetch_all("""
    SELECT
        domain,
        COUNT(*) AS total,
        SUM(CASE WHEN label = 'scam' THEN 1 ELSE 0 END) AS scam_total,
        SUM(CASE WHEN label = 'legitimate' THEN 1 ELSE 0 END) AS legit_total,
        MAX(created_at) AS last_seen
    FROM training_links
    WHERE domain IS NOT NULL
    GROUP BY domain
    ORDER BY total DESC, last_seen DESC
    LIMIT 100
    """)

    table_rows = []

    for row in rows:
        table_rows.append([
            h(row["domain"]),
            h(row["total"]),
            h(row["scam_total"]),
            h(row["legit_total"]),
            h(row["last_seen"]),
        ])

    html = f"""
    <div class="card">
        <h2>Agrupamento por domínio</h2>
        <p class="muted">
            Primeira versão de agrupamento de campanhas: domínios que aparecem repetidamente
            em links analisados.
        </p>

        {table_html(["Domínio", "Ocorrências", "Golpes", "Legítimos", "Última vez"], table_rows)}
    </div>
    """

    return render_admin(
        title="Campanhas",
        active="campaigns",
        page_title="Campanhas",
        page_subtitle="Agrupamento inicial de golpes por domínio.",
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": "Campanhas", "url": None},
        ],
        page_html=html,
        page_css=GLOBAL_PAGE_CSS,
        page_js=GLOBAL_PAGE_JS,
    )


def build_logs_page():
    rows = recent_activity_logs(120)

    table_rows = []

    for row in rows:
        table_rows.append([
            h(row["id"]),
            h(row["level"]),
            h(row["message"]),
            f"<code>{h(row['context_json'])}</code>",
            h(row["created_at"]),
        ])

    html = f"""
    <div class="card">
        <h2>Logs administrativos</h2>
        {table_html(["ID", "Nível", "Mensagem", "Contexto", "Criado em"], table_rows)}
    </div>
    """

    return render_admin(
        title="Logs",
        active="logs",
        page_title="Logs",
        page_subtitle="Eventos do painel administrativo.",
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": "Logs", "url": None},
        ],
        page_html=html,
        page_css=GLOBAL_PAGE_CSS,
        page_js=GLOBAL_PAGE_JS,
    )


def build_statistics_page():
    stats = get_dashboard_stats()

    html = f"""
    <div class="stats-grid">
        {stat_card(stats["samples"], "Amostras")}
        {stat_card(stats["links"], "Links")}
        {stat_card(stats["pdfs"], "PDFs")}
        {stat_card(stats["images"], "Imagens")}
        {stat_card(stats["scans"], "Crawls")}
        {stat_card(stats["pages"], "Páginas coletadas")}
        {stat_card(count_table("training_domains"), "Domínios")}
        {stat_card(count_table("admin_crawler_assets"), "Assets coletados")}
    </div>
    """

    return render_admin(
        title="Estatísticas",
        active="statistics",
        page_title="Estatísticas",
        page_subtitle="Métricas gerais do banco do Guardian.",
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": "Estatísticas", "url": None},
        ],
        page_html=html,
        page_css=GLOBAL_PAGE_CSS,
        page_js=GLOBAL_PAGE_JS,
    )


def build_simple_system_page(active, title, subtitle, content):
    html = f"""
    <div class="card">
        <h2>{h(title)}</h2>
        <p class="muted">{h(subtitle)}</p>
        {content}
    </div>
    """

    return render_admin(
        title=title,
        active=active,
        page_title=title,
        page_subtitle=subtitle,
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": title, "url": None},
        ],
        page_html=html,
        page_css=GLOBAL_PAGE_CSS,
        page_js=GLOBAL_PAGE_JS,
    )


# ==========================================================
# AUTENTICAÇÃO ADMINISTRATIVA
# ==========================================================

def _safe_next_url(value: str | None) -> str:
    """
    Permite apenas redirects internos após o login.
    """
    fallback = url_for("admin.dashboard")

    if not value:
        return fallback

    value = str(value).strip()

    if not value.startswith("/") or value.startswith("//"):
        return fallback

    return value


# ==========================================================
# ROTAS GET
# ==========================================================

@admin_bp.route("/")
@login_required
def index():
    return redirect(url_for("admin.dashboard"))


@admin_bp.route("/login", methods=["GET", "POST"])
def login():
    ensure_admin_tables()

    # O cookie opaco é a fonte de verdade para saber se já existe login.
    existing_user = _get_admin_auth_identity()

    if existing_user:
        return redirect(
            url_for("admin.dashboard")
        )

    if request.method == "POST":
        if not validate_csrf_request():
            admin_log(
                "WARNING",
                "Token CSRF inválido no login.",
                {
                    "ip": request.remote_addr,
                },
            )

            flash(
                "Sessão de login expirada. "
                "Recarregue a página e tente novamente.",
                "error",
            )

            return redirect(
                url_for("admin.login")
            )

        username = request.form.get(
            "username",
            "",
        ).strip()

        # Não use strip() na senha.
        password = request.form.get(
            "password",
            "",
        )

        totp_code = request.form.get(
            "totp_code",
            "",
        ).strip()

        valid, reason = verify_admin_credentials(
            username,
            password,
            totp_code,
        )

        if valid:
            next_url = _safe_next_url(
                request.args.get("next")
            )

            # Recria somente o estado auxiliar do Flask.
            # A autorização real ficará em admin_auth_sessions.
            session.clear()

            session["admin_logged"] = True
            session["admin_user"] = username
            session["admin_last_activity"] = int(
                datetime.now().timestamp()
            )
            session.permanent = True

            # Cria um CSRF novo já dentro da sessão pós-login.
            csrf_token()

            session.modified = True

            auth_token = _create_admin_auth_session(
                username
            )

            admin_log(
                "INFO",
                "Login administrativo realizado.",
                {
                    "username": username,
                    "ip": request.remote_addr,
                    "session_backend": "admin_auth_sessions",
                },
            )

            flash(
                "Login realizado com sucesso.",
                "success",
            )

            response = redirect(next_url)

            # Forçamos um cookie de autenticação independente do cookie
            # de sessão do Flask. Mesmo que a sessão Flask volte apenas
            # com CSRF, login_required continuará reconhecendo o usuário.
            _set_admin_auth_cookie(
                response,
                auth_token,
            )

            response.headers["Cache-Control"] = (
                "no-store, no-cache, must-revalidate, private"
            )
            response.headers["Pragma"] = "no-cache"

            return response

        admin_log(
            "WARNING",
            "Tentativa de login inválida.",
            {
                "username": username,
                "reason": reason,
                "ip": request.remote_addr,
            },
        )

        if reason in {
            "account_locked",
            "ip_rate_limited",
        }:
            flash(
                "Acesso temporariamente bloqueado por excesso "
                "de tentativas. Tente novamente mais tarde.",
                "error",
            )

        elif reason == "account_disabled":
            flash(
                "Esta conta administrativa está desativada.",
                "error",
            )

        elif reason == "invalid_totp":
            flash(
                "Código de autenticação inválido.",
                "error",
            )

        elif reason == "totp_dependency_missing":
            flash(
                "O MFA está configurado, mas o pacote pyotp "
                "não está instalado.",
                "error",
            )

        elif reason in {
            "admin_password_not_configured",
            "invalid_password_hash",
        }:
            flash(
                "A credencial administrativa não está configurada "
                "corretamente no servidor.",
                "error",
            )

        else:
            flash(
                "Usuário ou senha inválidos.",
                "error",
            )

    # Garante que o GET do login sempre gere uma sessão CSRF válida.
    csrf_token()
    session.modified = True

    response = current_app.make_response(
        render_template(
            "admin/login.html",
            title="Login",
            app_name=APP_NAME,
            app_version=APP_VERSION,
            totp_enabled=bool(
                totp_enabled()
            ),
        )
    )

    response.headers["Cache-Control"] = (
        "no-store, no-cache, must-revalidate, private"
    )
    response.headers["Pragma"] = "no-cache"

    return response


@admin_bp.route("/logout")
def logout():
    username = (
        _get_admin_auth_identity()
        or session.get("admin_user")
    )

    _revoke_admin_auth_session()

    if username:
        admin_log(
            "INFO",
            "Logout administrativo realizado.",
            {
                "username": username,
            },
        )

    session.clear()
    session.modified = True

    flash(
        "Você saiu do painel admin.",
        "info",
    )

    response = redirect(
        url_for("admin.login")
    )

    _delete_admin_auth_cookie(
        response
    )

    response.headers["Cache-Control"] = (
        "no-store, no-cache, must-revalidate, private"
    )

    return response


@admin_bp.route("/dashboard")
@login_required
def dashboard():
    return build_dashboard_page()


@admin_bp.route("/training", methods=["GET"])
@login_required
def training():
    return build_training_page()


@admin_bp.route("/review")
@login_required
def review_page():
    return build_review_page()


@admin_bp.route("/review/<int:sample_id>")
@login_required
def review_detail(sample_id):
    return build_review_detail_page(sample_id)


@admin_bp.route("/datasets")
@login_required
def datasets_page():
    return build_datasets_page()


@admin_bp.route("/crawler")
@login_required
def crawler():
    return build_crawler_page()


@admin_bp.route("/crawler/scan/<int:scan_id>")
@login_required
def crawler_scan_detail(scan_id):
    return build_crawler_scan_detail_page(scan_id)


@admin_bp.route("/emails")
@login_required
def emails_page():
    return build_emails_page()


@admin_bp.route("/analyses")
@login_required
def analyses_page():
    return build_analyses_page()


@admin_bp.route("/reports")
@login_required
def reports():
    return build_reports_page()


@admin_bp.route("/campaigns")
@login_required
def campaigns():
    return build_campaigns_page()


@admin_bp.route("/reputation")
@login_required
def reputation():
    return build_reputation_page()


@admin_bp.route("/statistics")
@login_required
def statistics_page():
    return build_statistics_page()


@admin_bp.route("/logs")
@login_required
def logs_page():
    return build_logs_page()


@admin_bp.route("/models")
@login_required
def models():
    model_root_dir()
    entries = list_model_entries()
    quality = dataset_quality_stats()
    jobs = recent_model_jobs(10)

    family_cards = ""
    for family, config in MODEL_FAMILIES.items():
        current = get_current_model_payload(family)
        current_text = "Nenhum modelo selecionado"
        if current and current.get("version"):
            status = "habilitado" if current.get("enabled", True) else "desabilitado"
            current_text = f"{current.get('version')} ({status})"

        family_cards += f"""
        <div class="card model-family-card">
            <h2>{h(config['label'])}</h2>
            <p class="muted">{h(config['description'])}</p>
            <div class="model-family-meta">
                <span><strong>{h(count_model_training_rows(family))}</strong> amostras aprovadas úteis</span>
                <span>Atual: <strong>{h(current_text)}</strong></span>
            </div>
        </div>
        """

    job_rows = []
    for job in jobs:
        job_rows.append([
            h(job["id"]),
            h(job["family"]),
            h(job["version"]),
            h(job["status"]),
            h(job["pid"] or "-"),
            f"<code>{h(job['log_file'] or '-')}</code>",
            h(job["created_at"]),
        ])

    content = f"""
    <div class="card">
        <h2>Treinar novo modelo</h2>
        <p class="muted">
            Gere um novo BERTimbau para corpo de texto ou PDF. O ideal é treinar usando amostras já aprovadas no review.
            Se deixar o nome/versão vazio, o treinador cria automaticamente a próxima versão.
        </p>

        <form method="POST" action="{url_for('admin.models_train')}">
            <div class="form-grid">
                <div class="field">
                    <label>Tipo de modelo</label>
                    <select name="family" required>
                        <option value="email_bert">BERTimbau - Corpo de texto</option>
                        <option value="pdf_bert">BERTimbau - PDF</option>
                    </select>
                </div>
                <div class="field">
                    <label>Nome/versão do modelo</label>
                    <input name="model_name" placeholder="Opcional. Ex: 0.1">
                </div>
            </div>
            <div class="form-grid">
                <div class="field"><label>Épocas</label><input name="epochs" type="number" min="1" max="20" value="3"></div>
                <div class="field"><label>Batch size</label><input name="batch_size" type="number" min="1" max="32" value="8"></div>
            </div>
            <div class="inline-actions model-options">
                <label><input type="checkbox" name="set_current" checked style="width:auto;"> Definir como modelo atual ao finalizar</label>
                <label><input type="checkbox" name="extract_pdf_text" checked style="width:auto;"> Extrair texto dos PDFs antes do treino</label>
            </div>
            <br>
            <button class="btn btn-primary" type="submit">Treinar novo modelo</button>
        </form>
    </div>

    <div class="stats-grid">
        {stat_card(quality['approved'], "Amostras aprovadas")}
        {stat_card(quality['scam'], "Golpes aprovados")}
        {stat_card(quality['legitimate'], "Legítimos aprovados")}
        {stat_card(quality['pending'], "Pendentes de review")}
    </div>

    <div class="section-grid">{family_cards}</div>

    <div class="card">
        <h2>Testar modelo ativo</h2>
        <form method="POST" action="{url_for('admin.models_test')}">
            <div class="field">
                <label>Família</label>
                <select name="family" required>
                    <option value="email_bert">BERTimbau - Corpo de texto</option>
                    <option value="pdf_bert">BERTimbau - PDF</option>
                </select>
            </div>
            <div class="field">
                <label>Texto para testar</label>
                <textarea name="text" required placeholder="Cole aqui uma mensagem suspeita..."></textarea>
            </div>
            <button class="btn btn-primary" type="submit">Testar modelo</button>
        </form>
    </div>

    <div class="card">
        <h2>Modelos salvos</h2>
        <p class="muted">O checkbox define qual versão será usada pelo Guardian. Apenas uma versão por família deve ficar ativa por vez.</p>
        {build_models_table(entries)}
    </div>

    <div class="card">
        <h2>Histórico de treinamentos</h2>
        {table_html(["ID", "Família", "Versão", "Status", "PID", "Log", "Criado em"], job_rows, "Nenhum treinamento iniciado.")}
    </div>
    """

    page_css = GLOBAL_PAGE_CSS + """
    .model-family-card h2 { margin-bottom: 8px; }
    .model-family-meta { display: flex; gap: 12px; flex-wrap: wrap; color: var(--muted); font-size: 13px; margin-top: 10px; }
    .inline-form { margin: 0; }
    .model-toggle { display: inline-flex; align-items: center; gap: 8px; white-space: nowrap; }
    .model-toggle input { width: auto; }
    .model-options label { color: var(--muted); font-size: 14px; }
    """

    return render_admin(
        title="Modelos",
        active="models",
        page_title="Modelos",
        page_subtitle="Gerencie versões do BERTimbau usadas pelo Guardian.",
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": "Modelos", "url": None},
        ],
        page_html=content,
        page_css=page_css,
        page_js=GLOBAL_PAGE_JS,
    )


@admin_bp.route("/antivirus")
@login_required
def antivirus_page():
    return build_antivirus_page()


@admin_bp.route("/antivirus/yara/upload", methods=["POST"])
@login_required
def antivirus_yara_upload():
    _, uploaded_rules, _, _ = _av_runtime()
    files = request.files.getlist("yara_files")
    installed = 0
    failed = []

    for file in files:
        if not file or not file.filename:
            continue

        original = file.filename
        ext = original.rsplit(".", 1)[-1].lower() if "." in original else ""
        payload = file.read(AV_MAX_RULE_BYTES + 1)
        digest = sha256_bytes(payload)

        if ext not in AV_YARA_EXTENSIONS:
            failed.append(f"{original}: extensão não permitida")
            _av_record_import(
                asset_type="yara",
                original_filename=original,
                stored_filename=None,
                sha256=digest,
                size_bytes=len(payload),
                format=ext,
                status="failed",
                error="extensão não permitida",
            )
            continue

        if len(payload) > AV_MAX_RULE_BYTES:
            failed.append(f"{original}: regra acima de {human_size(AV_MAX_RULE_BYTES)}")
            _av_record_import(
                asset_type="yara",
                original_filename=original,
                stored_filename=None,
                sha256=digest,
                size_bytes=len(payload),
                format=ext,
                status="failed",
                error="arquivo muito grande",
            )
            continue

        target = _av_unique_name(uploaded_rules, original)
        pending = target.with_name(target.name + ".pending")
        pending.write_bytes(payload)
        valid, error = _av_yara_validate(pending)

        if not valid:
            pending.unlink(missing_ok=True)
            failed.append(f"{original}: {error}")
            _av_record_import(
                asset_type="yara",
                original_filename=original,
                stored_filename=None,
                sha256=digest,
                size_bytes=len(payload),
                format=ext,
                status="failed",
                error=error,
            )
            continue

        pending.replace(target)
        rule_count = _av_rule_count(target)
        _av_record_import(
            asset_type="yara",
            original_filename=original,
            stored_filename=target.name,
            sha256=digest,
            size_bytes=len(payload),
            format=ext,
            source_tag=f"yara:{target.name}",
            status="completed",
            items_imported=rule_count,
            storage_path=str(target),
        )
        admin_log(
            "INFO",
            "Regra YARA instalada pelo Admin.",
            {"filename": target.name, "sha256": digest, "rules": rule_count},
        )
        installed += 1

    if installed:
        flash(f"{installed} arquivo(s) YARA validado(s) e instalado(s).", "success")
    if failed:
        flash("Falhas: " + "; ".join(failed[:5]), "error")
    return redirect(url_for("admin.antivirus_page"))


@admin_bp.route("/antivirus/yara/toggle", methods=["POST"])
@login_required
def antivirus_yara_toggle():
    _, uploaded_rules, _, _ = _av_runtime()
    relative = request.form.get("relative", "").strip()
    action = request.form.get("action", "").strip()

    try:
        target = (uploaded_rules.parent / relative).resolve()
        if uploaded_rules != target.parent and uploaded_rules not in target.parents:
            raise ValueError("Somente regras enviadas pelo Admin podem ser alteradas.")
        if not target.exists() or not target.is_file():
            raise FileNotFoundError("Regra não encontrada.")

        if action == "disable":
            if target.name.endswith(".disabled"):
                raise ValueError("A regra já está desativada.")
            target.rename(target.with_name(target.name + ".disabled"))
            admin_log("WARNING", "Regra YARA desativada.", {"rule": target.name})
            flash("Regra YARA desativada.", "success")

        elif action == "enable":
            if not target.name.endswith(".disabled"):
                raise ValueError("A regra já está ativa.")
            valid, error = _av_yara_validate(target)
            if not valid:
                raise ValueError(f"A regra não pode ser ativada: {error}")
            new_path = target.with_name(target.name[:-9])
            target.rename(new_path)
            admin_log("INFO", "Regra YARA ativada.", {"rule": new_path.name})
            flash("Regra YARA ativada.", "success")
        else:
            raise ValueError("Ação inválida.")

    except Exception as exc:
        flash(f"Não foi possível alterar a regra: {exc}", "error")

    return redirect(url_for("admin.antivirus_page"))


@admin_bp.route("/antivirus/yara/delete", methods=["POST"])
@login_required
def antivirus_yara_delete():
    _, uploaded_rules, _, _ = _av_runtime()
    relative = request.form.get("relative", "").strip()

    try:
        target = (uploaded_rules.parent / relative).resolve()
        if uploaded_rules != target.parent and uploaded_rules not in target.parents:
            raise ValueError("Somente regras enviadas pelo Admin podem ser removidas.")
        if not target.exists() or not target.is_file():
            raise FileNotFoundError("Regra não encontrada.")

        name = target.name
        target.unlink()
        admin_log("WARNING", "Regra YARA removida.", {"rule": name})
        flash("Regra YARA removida.", "success")
    except Exception as exc:
        flash(f"Erro ao remover regra: {exc}", "error")

    return redirect(url_for("admin.antivirus_page"))


@admin_bp.route("/antivirus/signatures/upload", methods=["POST"])
@login_required
def antivirus_signature_upload():
    _, _, imports_dir, _ = _av_runtime()
    files = request.files.getlist("signature_files")
    imported_files = 0
    imported_items = 0
    failed = []

    for file in files:
        if not file or not file.filename:
            continue

        original = file.filename
        ext = original.rsplit(".", 1)[-1].lower() if "." in original else ""
        if ext not in AV_HASH_EXTENSIONS:
            failed.append(f"{original}: formato não suportado")
            continue

        payload = file.read(AV_MAX_SIGNATURE_BYTES + 1)
        if len(payload) > AV_MAX_SIGNATURE_BYTES:
            failed.append(f"{original}: acima de {human_size(AV_MAX_SIGNATURE_BYTES)}")
            continue

        digest = sha256_bytes(payload)
        target = _av_unique_name(imports_dir, original)
        target.write_bytes(payload)

        try:
            count, source_tag = _av_import_one_signature(target)
            _av_record_import(
                asset_type="signature",
                original_filename=original,
                stored_filename=target.name,
                sha256=digest,
                size_bytes=len(payload),
                format=ext,
                source_tag=source_tag,
                status="completed",
                items_imported=count,
                storage_path=str(target),
            )
            admin_log(
                "INFO",
                "Base de assinaturas importada.",
                {"filename": target.name, "items": count, "source": source_tag},
            )
            imported_files += 1
            imported_items += count
        except Exception as exc:
            _av_record_import(
                asset_type="signature",
                original_filename=original,
                stored_filename=target.name,
                sha256=digest,
                size_bytes=len(payload),
                format=ext,
                status="failed",
                storage_path=str(target),
                error=repr(exc),
            )
            failed.append(f"{original}: {exc}")

    if imported_files:
        flash(
            f"{imported_files} arquivo(s) importado(s), "
            f"{imported_items} assinatura(s) processada(s).",
            "success",
        )
    if failed:
        flash("Falhas: " + "; ".join(failed[:5]), "error")

    return redirect(url_for("admin.antivirus_page"))


@admin_bp.route("/antivirus/signatures/remove", methods=["POST"])
@login_required
def antivirus_signature_remove():
    import_id = request.form.get("import_id", "").strip()

    try:
        row = fetch_one(
            "SELECT * FROM admin_antivirus_imports WHERE id = ?",
            (int(import_id),),
        )
        if (
            not row
            or row.get("asset_type") != "signature"
            or not row.get("source_tag")
        ):
            raise ValueError("Importação não encontrada ou não removível.")

        config, _, _, _ = _av_runtime()
        from guardian_antivirus.signature_db import delete_source

        removed = delete_source(config.signature_db, row["source_tag"])
        conn = get_conn()
        cur = conn.cursor()
        cur.execute(
            """
            UPDATE admin_antivirus_imports
            SET status = 'removed', error = ?
            WHERE id = ?
            """,
            (f"{removed} registro(s) removido(s)", int(import_id)),
        )
        conn.commit()
        conn.close()

        admin_log(
            "WARNING",
            "Assinaturas removidas do banco local.",
            {
                "import_id": int(import_id),
                "source": row["source_tag"],
                "removed": removed,
            },
        )
        flash(f"{removed} assinatura(s) removida(s) do banco.", "success")
    except Exception as exc:
        flash(f"Erro ao remover assinaturas: {exc}", "error")

    return redirect(url_for("admin.antivirus_page"))


@admin_bp.route("/antivirus/test", methods=["POST"])
@login_required
def antivirus_test_scan():
    file = request.files.get("test_file")
    if not file or not file.filename:
        flash("Selecione um arquivo para testar.", "error")
        return redirect(url_for("admin.antivirus_page"))

    _, _, _, test_dir = _av_runtime()
    original = file.filename
    payload = file.read(AV_MAX_TEST_BYTES + 1)
    if len(payload) > AV_MAX_TEST_BYTES:
        flash(
            f"Arquivo acima do limite de teste ({human_size(AV_MAX_TEST_BYTES)}).",
            "error",
        )
        return redirect(url_for("admin.antivirus_page"))

    digest = sha256_bytes(payload)
    target = _av_unique_name(test_dir, original)
    target.write_bytes(payload)
    started = datetime.now()

    try:
        from guardian_antivirus import scan_file

        result = scan_file(str(target))
        duration_ms = (datetime.now() - started).total_seconds() * 1000

        conn = get_conn()
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO admin_antivirus_tests
            (original_filename, sha256, size_bytes, detected_type, score,
             confidence, verdict, duration_ms, result_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                original,
                digest,
                len(payload),
                result.get("detected_type"),
                float(result.get("score") or 0),
                float(result.get("confidence") or 0),
                result.get("verdict_label") or result.get("verdict"),
                duration_ms,
                json.dumps(result, ensure_ascii=False),
                now(),
            ),
        )
        test_id = cur.lastrowid
        conn.commit()
        conn.close()

        admin_log(
            "INFO",
            "Teste do Guardian Antivirus executado.",
            {
                "test_id": test_id,
                "filename": original,
                "score": result.get("score"),
                "duration_ms": duration_ms,
            },
        )
        return redirect(url_for("admin.antivirus_test_detail", test_id=test_id))

    except Exception as exc:
        admin_log(
            "ERROR",
            "Erro em teste do Guardian Antivirus.",
            {
                "filename": original,
                "error": repr(exc),
                "traceback": traceback.format_exc(),
            },
        )
        flash(f"Erro ao executar antivírus: {exc}", "error")
        return redirect(url_for("admin.antivirus_page"))
    finally:
        try:
            target.unlink()
        except Exception:
            pass


@admin_bp.route("/antivirus/test/<int:test_id>")
@login_required
def antivirus_test_detail(test_id):
    row = fetch_one(
        "SELECT * FROM admin_antivirus_tests WHERE id = ?",
        (test_id,),
    )
    if not row:
        flash("Teste não encontrado.", "error")
        return redirect(url_for("admin.antivirus_page"))

    result = json_loads_safe(row.get("result_json"), {})
    finding_rows = []
    for item in result.get("findings") or []:
        finding_rows.append(
            [
                h(item.get("engine") or "-"),
                h(item.get("severity") or "-"),
                h(item.get("label") or "-"),
                h(item.get("risk") or 0),
                h(f"{float(item.get('confidence') or 0) * 100:.0f}%"),
                h(item.get("description") or "-"),
            ]
        )

    tree = _av_test_result_tree(result)
    html = f"""
    <div class="stats-grid">
      {stat_card(f"{float(row.get('score') or 0):.2f}/10", 'Risk score')}
      {stat_card(f"{float(row.get('confidence') or 0) * 100:.0f}%", 'Confiança')}
      {stat_card(row.get('detected_type') or '-', 'Tipo real')}
      {stat_card(f"{float(row.get('duration_ms') or 0):.1f} ms", 'Tempo')}
    </div>
    <div class="card"><h2>Árvore da análise</h2>{tree}</div>
    <div class="card"><h2>Evidências</h2>{table_html(['Engine', 'Severidade', 'Evidência', 'Risk', 'Confidence', 'Descrição'], finding_rows, 'Nenhuma evidência de risco.')}</div>
    <div class="card"><h2>JSON técnico</h2><pre class="code-box">{h(pretty_json(result))}</pre></div>
    """

    css = GLOBAL_PAGE_CSS + """
    .av-tree-node{padding:9px 0 9px 15px;border-left:1px solid var(--border);margin-left:7px}
    .av-tree-node.depth-0{border-left:0;margin-left:0;padding-left:0}
    """

    return render_admin(
        title="Antivirus Test",
        active="antivirus",
        page_title=f"Scan #{test_id}",
        page_subtitle=row.get("original_filename") or "Teste do Guardian Antivirus",
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": "Antivírus", "url": url_for("admin.antivirus_page")},
            {"label": f"Scan #{test_id}", "url": None},
        ],
        page_html=html,
        page_css=css,
        page_js=GLOBAL_PAGE_JS,
    )


@admin_bp.route("/models/train", methods=["POST"])
@login_required
def models_train():
    family = request.form.get("family", "").strip()
    version = request.form.get("model_name", "").strip() or None
    epochs = int_from_form("epochs", default=3, minimum=1, maximum=20)
    batch_size = int_from_form("batch_size", default=8, minimum=1, maximum=32)
    extract_pdf_text = bool_from_form("extract_pdf_text", default=True)
    set_current = bool_from_form("set_current", default=True)

    if not validate_model_family(family):
        flash("Tipo de modelo inválido.", "error")
        return redirect(url_for("admin.models"))

    if version and not validate_model_version(version):
        flash("Nome/versão inválido. Use formato x.x, por exemplo 0.1 ou 0.2.", "error")
        return redirect(url_for("admin.models"))

    try:
        result = start_model_training_process(
            family=family,
            version=version,
            epochs=epochs,
            batch_size=batch_size,
            extract_pdf_text=extract_pdf_text,
            set_current=set_current,
        )
        flash(f"Treinamento iniciado em segundo plano. PID: {result['pid']}", "success")
    except Exception as e:
        admin_log(
            "ERROR",
            "Erro ao iniciar treinamento de modelo.",
            {"family": family, "version": version, "error": repr(e), "traceback": traceback.format_exc()},
        )
        flash(f"Erro ao iniciar treinamento: {repr(e)}", "error")

    return redirect(url_for("admin.models"))


@admin_bp.route("/models/test", methods=["POST"])
@login_required
def models_test():
    family = request.form.get("family", "").strip()
    text = request.form.get("text", "").strip()

    if not validate_model_family(family):
        flash("Família de modelo inválida.", "error")
        return redirect(url_for("admin.models"))

    if not text:
        flash("Digite um texto para testar.", "error")
        return redirect(url_for("admin.models"))

    try:
        result = predict_with_trainer(family=family, text=text)
        result_json = pretty_json(result)
        html = f"""
        <div class="card">
            <h2>Resultado do teste</h2>
            <div class="stats-grid">
                {stat_card(result.get('classification'), "Classificação")}
                {stat_card(result.get('scam_probability'), "Prob. golpe")}
                {stat_card(result.get('legitimate_probability'), "Prob. legítimo")}
                {stat_card(family, "Família")}
            </div>
            <h2>JSON completo</h2>
            <div class="code-box">{h(result_json)}</div>
        </div>
        <div class="card">
            <h2>Texto testado</h2>
            <div class="code-box">{h(text)}</div>
        </div>
        """
        return render_admin(
            title="Teste de modelo",
            active="models",
            page_title="Teste de modelo",
            page_subtitle="Resultado de inferência com o modelo ativo.",
            breadcrumbs=[
                {"label": "Admin", "url": url_for("admin.dashboard")},
                {"label": "Modelos", "url": url_for("admin.models")},
                {"label": "Teste", "url": None},
            ],
            actions=[{"label": "Voltar aos modelos", "url": url_for("admin.models"), "type": "primary"}],
            page_html=html,
            page_css=GLOBAL_PAGE_CSS,
            page_js=GLOBAL_PAGE_JS,
        )
    except Exception as e:
        admin_log("ERROR", "Erro ao testar modelo.", {"family": family, "error": repr(e), "traceback": traceback.format_exc()})
        flash(f"Erro ao testar modelo: {repr(e)}", "error")
        return redirect(url_for("admin.models"))


@admin_bp.route("/models/use", methods=["POST"])
@login_required
def models_use():
    family = request.form.get("family", "").strip()
    version = request.form.get("version", "").strip()
    use_model = request.form.get("use_model") == "1"

    if not validate_model_family(family) or not validate_model_version(version):
        flash("Modelo inválido.", "error")
        return redirect(url_for("admin.models"))

    try:
        if use_model:
            set_current_model_payload(family, version, enabled=True)
            flash(f"Modelo {family}/{version} definido como ativo.", "success")
        else:
            current = get_current_model_payload(family)
            if current and current.get("version") == version:
                disable_current_model(family)
                flash(f"Modelo {family}/{version} desabilitado.", "info")
            else:
                flash("Esse modelo já não estava ativo.", "info")

        admin_log("INFO", "Uso de modelo atualizado.", {"family": family, "version": version, "use_model": use_model})

    except Exception as e:
        admin_log(
            "ERROR",
            "Erro ao atualizar modelo ativo.",
            {"family": family, "version": version, "error": repr(e), "traceback": traceback.format_exc()},
        )
        flash(f"Erro ao atualizar modelo: {repr(e)}", "error")

    return redirect(url_for("admin.models"))


@admin_bp.route("/models/download/<family>/<version>")
@login_required
def models_download(family, version):
    if not validate_model_family(family) or not validate_model_version(version):
        flash("Modelo inválido.", "error")
        return redirect(url_for("admin.models"))

    try:
        version_dir = model_version_dir(family, version)
        if not version_dir.exists():
            flash("Modelo não encontrado.", "error")
            return redirect(url_for("admin.models"))

        export_dir = Path(MODEL_EXPORT_DIR)
        export_dir.mkdir(parents=True, exist_ok=True)
        archive_base = export_dir / f"{family}_{version}"
        zip_path = shutil.make_archive(str(archive_base), "zip", root_dir=str(version_dir))

        admin_log("INFO", "Modelo exportado para download.", {"family": family, "version": version, "zip_path": zip_path})

        return send_file(
            zip_path,
            as_attachment=True,
            download_name=f"guardian_{family}_{version}.zip",
        )

    except Exception as e:
        admin_log(
            "ERROR",
            "Erro ao baixar modelo.",
            {"family": family, "version": version, "error": repr(e), "traceback": traceback.format_exc()},
        )
        flash(f"Erro ao baixar modelo: {repr(e)}", "error")
        return redirect(url_for("admin.models"))


@admin_bp.route("/models/delete", methods=["POST"])
@login_required
def models_delete():
    family = request.form.get("family", "").strip()
    version = request.form.get("version", "").strip()

    if not validate_model_family(family) or not validate_model_version(version):
        flash("Modelo inválido.", "error")
        return redirect(url_for("admin.models"))

    try:
        version_dir = model_version_dir(family, version)

        if not version_dir.exists():
            flash("Modelo não encontrado.", "error")
            return redirect(url_for("admin.models"))

        shutil.rmtree(version_dir)
        clear_current_model_if_version(family, version)

        admin_log("WARNING", "Modelo deletado.", {"family": family, "version": version})
        flash(f"Modelo {family}/{version} deletado.", "success")

    except Exception as e:
        admin_log(
            "ERROR",
            "Erro ao deletar modelo.",
            {"family": family, "version": version, "error": repr(e), "traceback": traceback.format_exc()},
        )
        flash(f"Erro ao deletar modelo: {repr(e)}", "error")

    return redirect(url_for("admin.models"))


@admin_bp.route("/trainers")
@login_required
def trainers_page():
    content = f"""
    <p>
        <span class="status-dot"></span>
        Dataset disponível para treinamento.
    </p>

    <div class="stats-grid">
        {stat_card(count_table("training_samples"), "Amostras")}
        {stat_card(count_table("training_texts"), "Textos")}
        {stat_card(count_table("training_links"), "Links")}
        {stat_card(count_table("training_pdfs"), "PDFs")}
    </div>

    <div class="code-box">
        Próximo passo: conectar train_models.py para gerar modelos em /models.
    </div>
    """

    return build_simple_system_page(
        active="trainers",
        title="Treinadores",
        subtitle="Preparação dos dados para treinamento dos modelos.",
        content=content,
    )


@admin_bp.route("/queue")
@login_required
def queue_page():
    content = f"""
    <div class="stats-grid">
        {stat_card(count_table("training_samples"), "Itens processados")}
        {stat_card(count_table("training_website_scans"), "Crawls executados")}
        {stat_card(count_table("admin_activity_logs"), "Eventos")}
        {stat_card(0, "Pendentes")}
    </div>

    <p class="muted">
        A fila real pode ser conectada depois com Celery, RQ ou uma tabela própria de jobs.
    </p>
    """

    return build_simple_system_page(
        active="queue",
        title="Fila",
        subtitle="Visão inicial da fila de processamento.",
        content=content,
    )


@admin_bp.route("/websocket")
@login_required
def websocket_page():
    content = """
    <div class="code-box">
        Endpoint planejado: /socket.io<br>
        Eventos planejados:<br>
        - crawler_started<br>
        - crawler_page_collected<br>
        - crawler_finished<br>
        - email_received<br>
        - analysis_finished
    </div>

    <p class="muted">
        Esta área servirá para monitorar crawlers e análises em tempo real.
    </p>
    """

    return build_simple_system_page(
        active="websocket",
        title="WebSocket",
        subtitle="Monitoramento em tempo real do Guardian.",
        content=content,
    )


@admin_bp.route("/api")
@login_required
def api_page():
    content = f"""
    <div class="stats-grid">
        {stat_card(count_table("admin_api_tokens"), "Tokens cadastrados")}
        {stat_card(0, "Tokens ativos")}
        {stat_card(0, "Requests hoje")}
        {stat_card(0, "Erros hoje")}
    </div>

    <div class="code-box">
        Endpoints futuros:<br>
        POST /api/analyze/text<br>
        POST /api/analyze/url<br>
        POST /api/analyze/email<br>
        GET /api/report/&lt;code&gt;
    </div>
    """

    return build_simple_system_page(
        active="api",
        title="API",
        subtitle="Integrações externas e tokens.",
        content=content,
    )


@admin_bp.route("/settings")
@login_required
def settings():
    content = f"""
    <div class="table-wrap">
        <table>
            <tbody>
                <tr>
                    <th>App</th>
                    <td>{h(APP_NAME)}</td>
                </tr>
                <tr>
                    <th>Versão</th>
                    <td>{h(APP_VERSION)}</td>
                </tr>
                <tr>
                    <th>Uploads</th>
                    <td>{h(UPLOAD_DIR)}</td>
                </tr>
                <tr>
                    <th>Crawler em rede privada</th>
                    <td>{'Permitido' if PRIVATE_CRAWL_ALLOWED else 'Bloqueado'}</td>
                </tr>
                <tr>
                    <th>Admin user</th>
                    <td>{h(configured_admin_user())}</td>
                </tr>
                <tr>
                    <th>Senha administrativa</th>
                    <td>{'Hash configurado' if os.getenv('GUARDIAN_ADMIN_PASSWORD_HASH', '').strip() else 'Legacy GUARDIAN_ADMIN_PASS' if os.getenv('GUARDIAN_ADMIN_PASS', '') else 'Não configurada'}</td>
                </tr>
                <tr>
                    <th>MFA / TOTP</th>
                    <td>{'Ativado' if totp_enabled() else 'Desativado'}</td>
                </tr>
                <tr>
                    <th>Cookie Secure</th>
                    <td>{'Ativado' if os.getenv('GUARDIAN_COOKIE_SECURE', '1') == '1' else 'Desativado'}</td>
                </tr>
            </tbody>
        </table>
    </div>
    """

    return build_simple_system_page(
        active="settings",
        title="Configurações",
        subtitle="Configurações atuais do painel administrativo.",
        content=content,
    )


# ==========================================================
# ROTAS POST
# ==========================================================

@admin_bp.route("/review/action", methods=["POST"])
@login_required
def review_action():
    sample_id = request.form.get("sample_id")
    label = request.form.get("label")
    review_status = request.form.get("review_status", "approved")
    reviewer_notes = request.form.get("reviewer_notes", "").strip()
    quality_score = float_from_form("quality_score", default=1.0, minimum=0.0, maximum=1.0)
    use_for_training = request.form.get("use_for_training", "1") != "0"
    update_reputation = bool_from_form("update_reputation", default=True)

    try:
        sample_id = int(sample_id)
    except Exception:
        flash("Amostra inválida.", "error")
        return redirect(url_for("admin.review_page"))

    if not validate_label(label):
        flash("Label inválida.", "error")
        return redirect(url_for("admin.review_detail", sample_id=sample_id))

    if not validate_review_status(review_status):
        flash("Status de revisão inválido.", "error")
        return redirect(url_for("admin.review_detail", sample_id=sample_id))

    try:
        set_review_status(
            sample_id=sample_id,
            label=label,
            review_status=review_status,
            use_for_training=use_for_training,
            quality_score=quality_score,
            reviewer_notes=reviewer_notes,
        )
        if update_reputation and review_status == "approved":
            apply_reputation_from_sample(sample_id, label, notes=reviewer_notes)

        admin_log("INFO", "Amostra revisada.", {
            "sample_id": sample_id,
            "label": label,
            "review_status": review_status,
            "use_for_training": use_for_training,
            "quality_score": quality_score,
        })
        flash("Review salvo com sucesso.", "success")
    except Exception as e:
        admin_log("ERROR", "Erro ao salvar review.", {"sample_id": sample_id, "error": repr(e), "traceback": traceback.format_exc()})
        flash(f"Erro ao salvar review: {repr(e)}", "error")

    return redirect(request.referrer or url_for("admin.review_detail", sample_id=sample_id))


@admin_bp.route("/training/text", methods=["POST"])
@login_required
def training_text():
    label = request.form.get("label")
    text = request.form.get("text", "").strip()
    notes = request.form.get("notes", "").strip()

    if not validate_label(label):
        flash("Label inválida.", "error")
        return redirect(url_for("admin.training"))

    if not text:
        flash("O texto não pode estar vazio.", "error")
        return redirect(url_for("admin.training"))

    sample_id = create_training_sample(
        label=label,
        source_type="text",
        source_name="manual_text",
        notes=notes,
        reviewed=0,
    )

    save_training_text(
        sample_id=sample_id,
        text=text,
        text_type="manual_text",
    )

    admin_log("INFO", "Texto salvo no dataset.", {"sample_id": sample_id})
    flash("Texto salvo no dataset de treinamento.", "success")

    return redirect(url_for("admin.datasets_page"))


@admin_bp.route("/training/link", methods=["POST"])
@login_required
def training_link():
    label = request.form.get("label")
    url = normalize_url(request.form.get("url", ""))
    notes = request.form.get("notes", "").strip()
    do_crawl = bool_from_form("do_crawl", default=True)
    max_pages = int_from_form("max_pages", default=5, minimum=1, maximum=30)

    if not validate_label(label):
        flash("Label inválida.", "error")
        return redirect(url_for("admin.training"))

    if not url:
        flash("O link não pode estar vazio.", "error")
        return redirect(url_for("admin.training"))

    domain = extract_domain_from_url(url)

    sample_id = create_training_sample(
        label=label,
        source_type="link",
        source_name=url,
        notes=notes,
        reviewed=0,
    )

    link_row_id = save_training_link(
        sample_id=sample_id,
        url=url,
        domain=domain,
        label=label,
    )

    if domain:
        save_training_domain(
            sample_id=sample_id,
            domain=domain,
            label=label,
            is_verified=1 if label == "legitimate" else 0,
            source="manual_admin_link",
        )

        upsert_reputation_domain(
            domain=domain,
            label=label,
            risk_score=0.9 if label == "scam" else 0.1 if label == "legitimate" else 0.5,
            confidence=0.75,
            source="manual_admin_link",
            notes=notes,
        )

    upsert_reputation_url(
        url=url,
        domain=domain,
        label=label,
        risk_score=0.9 if label == "scam" else 0.1 if label == "legitimate" else 0.5,
        confidence=0.75,
        source="manual_admin_link",
        notes=notes,
    )

    if do_crawl:
        try:
            crawl_result = crawl_and_save_training(
                start_url=url,
                sample_id=sample_id,
                label=label,
                max_pages=max_pages,
            )

            first_page = crawl_result["pages"][0] if crawl_result["pages"] else {}

            update_training_link_result(
                row_id=link_row_id,
                final_url=first_page.get("final_url"),
                status_code=first_page.get("status_code"),
            )

            flash(
                f"Link salvo e crawler finalizado: {crawl_result['total_pages']} página(s) coletada(s).",
                "success",
            )

        except Exception as e:
            admin_log(
                "ERROR",
                "Erro no crawler ao salvar link.",
                {
                    "url": url,
                    "error": repr(e),
                    "traceback": traceback.format_exc(),
                },
            )

            flash(f"Link salvo, mas o crawler falhou: {repr(e)}", "error")
            return redirect(url_for("admin.datasets_page"))

    else:
        flash("Link salvo sem executar crawler.", "success")

    return redirect(url_for("admin.datasets_page"))


@admin_bp.route("/training/domain", methods=["POST"])
@login_required
def training_domain():
    label = request.form.get("label")
    domain = normalize_domain(request.form.get("domain", ""))
    notes = request.form.get("notes", "").strip()

    if not validate_label(label):
        flash("Label inválida.", "error")
        return redirect(url_for("admin.training"))

    if not domain:
        flash("O domínio não pode estar vazio.", "error")
        return redirect(url_for("admin.training"))

    sample_id = create_training_sample(
        label=label,
        source_type="domain",
        source_name=domain,
        notes=notes,
        reviewed=0,
    )

    save_training_domain(
        sample_id=sample_id,
        domain=domain,
        label=label,
        is_verified=1 if label == "legitimate" else 0,
        source="manual_admin_domain",
    )

    upsert_reputation_domain(
        domain=domain,
        label=label,
        risk_score=0.9 if label == "scam" else 0.1 if label == "legitimate" else 0.5,
        confidence=0.8,
        source="manual_admin_domain",
        notes=notes,
    )

    admin_log("INFO", "Domínio salvo.", {"sample_id": sample_id, "domain": domain})
    flash("Domínio salvo no dataset e na reputação.", "success")

    return redirect(url_for("admin.reputation"))


@admin_bp.route("/training/pdf", methods=["POST"])
@login_required
def training_pdf():
    label = request.form.get("label")
    notes = request.form.get("notes", "").strip()
    file = request.files.get("pdf")

    if not validate_label(label):
        flash("Label inválida.", "error")
        return redirect(url_for("admin.training"))

    if not file or not file.filename:
        flash("Envie um PDF.", "error")
        return redirect(url_for("admin.training"))

    if not file.filename.lower().endswith(".pdf"):
        flash("O arquivo precisa ser PDF.", "error")
        return redirect(url_for("admin.training"))

    saved = save_uploaded_file(file, PDF_DIR)

    sample_id = create_training_sample(
        label=label,
        source_type="pdf",
        source_name=saved["filename"],
        notes=notes,
        reviewed=0,
    )

    save_training_pdf(
        sample_id=sample_id,
        filename=saved["filename"],
        content_type=saved["content_type"],
        file_path=saved["file_path"],
        size_bytes=saved["size_bytes"],
        sha256=saved["sha256"],
        extracted_text=None,
    )

    upsert_reputation_file_hash(
        sha256=saved["sha256"],
        file_type="pdf",
        label=label,
        risk_score=0.9 if label == "scam" else 0.1 if label == "legitimate" else 0.5,
        confidence=0.75,
        source="manual_admin_pdf",
        description=notes,
    )

    admin_log("INFO", "PDF salvo.", {"sample_id": sample_id, "sha256": saved["sha256"]})
    flash("PDF salvo no dataset e hash registrado.", "success")

    return redirect(url_for("admin.datasets_page"))


@admin_bp.route("/training/image", methods=["POST"])
@login_required
def training_image():
    label = request.form.get("label")
    notes = request.form.get("notes", "").strip()
    file = request.files.get("image")

    if not validate_label(label):
        flash("Label inválida.", "error")
        return redirect(url_for("admin.training"))

    if not file or not file.filename:
        flash("Envie uma imagem.", "error")
        return redirect(url_for("admin.training"))

    if not (file.content_type or "").startswith("image/"):
        flash("O arquivo precisa ser uma imagem.", "error")
        return redirect(url_for("admin.training"))

    saved = save_uploaded_file(file, IMAGE_DIR)

    sample_id = create_training_sample(
        label=label,
        source_type="image",
        source_name=saved["filename"],
        notes=notes,
        reviewed=0,
    )

    save_training_image(
        sample_id=sample_id,
        filename=saved["filename"],
        content_type=saved["content_type"],
        file_path=saved["file_path"],
        size_bytes=saved["size_bytes"],
        sha256=saved["sha256"],
        label=label,
    )

    upsert_reputation_image_hash(
        sha256=saved["sha256"],
        label=label,
        risk_score=0.9 if label == "scam" else 0.1 if label == "legitimate" else 0.5,
        confidence=0.75,
        source="manual_admin_image",
        description=notes,
    )

    admin_log("INFO", "Imagem salva.", {"sample_id": sample_id, "sha256": saved["sha256"]})
    flash("Imagem salva no dataset e hash registrado.", "success")

    return redirect(url_for("admin.datasets_page"))


@admin_bp.route("/training/email", methods=["POST"])
@login_required
def training_email_upload():
    label = request.form.get("label")
    notes = request.form.get("notes", "").strip()
    file = request.files.get("email_file")
    analyze_websites = bool_from_form("analyze_websites", default=True)
    max_pages = int_from_form("max_pages", default=3, minimum=1, maximum=20)

    if not validate_label(label):
        flash("Label inválida.", "error")
        return redirect(url_for("admin.training"))

    if not file or not file.filename:
        flash("Envie um arquivo .eml.", "error")
        return redirect(url_for("admin.training"))

    try:
        result = process_uploaded_email(
            file=file,
            label=label,
            notes=notes,
            analyze_websites=analyze_websites,
            max_pages=max_pages,
        )

        flash(
            f"E-mail processado. Links: {len(result['links'])}, PDFs: {result['pdfs']}, imagens: {result['images']}.",
            "success",
        )

    except Exception as e:
        admin_log(
            "ERROR",
            "Erro ao processar e-mail enviado.",
            {
                "filename": file.filename,
                "error": repr(e),
                "traceback": traceback.format_exc(),
            },
        )

        flash(f"Erro ao processar e-mail: {repr(e)}", "error")

    return redirect(url_for("admin.emails_page"))


@admin_bp.route("/crawler/run", methods=["POST"])
@login_required
def crawler_run():
    label = request.form.get("label", "unknown")
    url = normalize_url(request.form.get("url", ""))
    notes = request.form.get("notes", "").strip()
    max_pages = int_from_form("max_pages", default=10, minimum=1, maximum=50)

    if not validate_label(label):
        flash("Label inválida.", "error")
        return redirect(url_for("admin.crawler"))

    if not url:
        flash("Informe uma URL.", "error")
        return redirect(url_for("admin.crawler"))

    try:
        sample_id = create_training_sample(
            label=label,
            source_type="website",
            source_name=url,
            notes=notes,
            reviewed=0,
        )

        domain = extract_domain_from_url(url)

        save_training_link(
            sample_id=sample_id,
            url=url,
            domain=domain,
            label=label,
        )

        if domain:
            save_training_domain(
                sample_id=sample_id,
                domain=domain,
                label=label,
                is_verified=1 if label == "legitimate" else 0,
                source="manual_crawler",
            )

        result = crawl_and_save_training(
            start_url=url,
            sample_id=sample_id,
            label=label,
            max_pages=max_pages,
        )

        flash(
            f"Crawler finalizado: {result['total_pages']} página(s) coletada(s).",
            "success",
        )

    except Exception as e:
        admin_log(
            "ERROR",
            "Erro no crawler manual.",
            {
                "url": url,
                "error": repr(e),
                "traceback": traceback.format_exc(),
            },
        )

        flash(f"Erro no crawler: {repr(e)}", "error")

    return redirect(url_for("admin.crawler"))


@admin_bp.route("/reputation/domain", methods=["POST"])
@login_required
def reputation_domain_post():
    domain = normalize_domain(request.form.get("domain", ""))
    label = request.form.get("label")
    notes = request.form.get("notes", "").strip()

    if not domain:
        flash("Domínio inválido.", "error")
        return redirect(url_for("admin.reputation"))

    if not validate_label(label):
        flash("Label inválida.", "error")
        return redirect(url_for("admin.reputation"))

    upsert_reputation_domain(
        domain=domain,
        label=label,
        risk_score=0.9 if label == "scam" else 0.1 if label == "legitimate" else 0.5,
        confidence=0.85,
        source="manual_reputation",
        notes=notes,
    )

    admin_log("INFO", "Reputação de domínio atualizada.", {"domain": domain, "label": label})
    flash("Reputação salva.", "success")

    return redirect(url_for("admin.reputation"))


# ==========================================================
# GUARDIAN ADMIN - OPERATIONS / OBSERVABILITY
# ==========================================================
# Esta seção estende o painel existente sem substituir treinamento,
# review, crawler, reputação ou gerenciamento de modelos.

from collections import deque as _deque
from pathlib import Path as _Path
import mimetypes as _mimetypes
import platform as _platform
import time as _time

from flask import jsonify as _jsonify, send_from_directory as _send_from_directory, Response as _Response


GUARDIAN_PROJECT_ROOT = _Path(
    os.getenv(
        "GUARDIAN_PROJECT_ROOT",
        str(_Path(__file__).resolve().parent.parent),
    )
).expanduser().resolve()

GUARDIAN_DOCS_DIR = _Path(
    os.getenv(
        "GUARDIAN_DOCS_DIR",
        str(GUARDIAN_PROJECT_ROOT / "docs"),
    )
).expanduser()

GUARDIAN_DOC_EXTENSIONS = {
    "pdf", "txt", "md", "doc", "docx", "odt",
    "ppt", "pptx", "odp", "xls", "xlsx", "ods",
    "csv", "json",
}

_SYSTEM_HISTORY = _deque(maxlen=120)


def _table_exists(table_name):
    row = fetch_one(
        "SELECT name FROM sqlite_master WHERE type='table' AND name = ? LIMIT 1",
        (table_name,),
    )
    return bool(row)


def _table_columns_set(table_name):
    if not _table_exists(table_name):
        return set()
    rows = fetch_all(f"PRAGMA table_info({table_name})")
    return {str(row.get("name")) for row in rows if row.get("name")}


def _safe_limit(value, default=100, maximum=500):
    try:
        value = int(value)
    except Exception:
        value = default
    return max(1, min(maximum, value))


def _safe_document_name(filename):
    value = safe_filename(filename or "documento")
    value = value.strip(".")
    return value or "documento"


def _ensure_documents_table():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS admin_documents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        filename TEXT NOT NULL,
        original_filename TEXT,
        mime_type TEXT,
        size_bytes INTEGER,
        sha256 TEXT,
        storage_path TEXT,
        uploaded_at TEXT
    )
    """)
    cur.execute("""
    CREATE INDEX IF NOT EXISTS idx_admin_documents_uploaded_at
    ON admin_documents(uploaded_at)
    """)
    conn.commit()
    conn.close()


def _read_proc_memory():
    result = {
        "total": 0,
        "available": 0,
        "used": 0,
        "percent": 0.0,
    }
    try:
        data = {}
        for line in _Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if ":" not in line:
                continue
            key, raw = line.split(":", 1)
            parts = raw.strip().split()
            if not parts:
                continue
            data[key] = int(parts[0]) * 1024

        total = int(data.get("MemTotal", 0))
        available = int(data.get("MemAvailable", data.get("MemFree", 0)))
        used = max(0, total - available)

        result.update({
            "total": total,
            "available": available,
            "used": used,
            "percent": round((used / total * 100.0) if total else 0.0, 2),
        })
    except Exception:
        pass

    return result


def get_system_metrics():
    """Retorna métricas do host. Usa psutil quando disponível e possui fallback Linux."""
    timestamp = datetime.now().isoformat(timespec="seconds")

    cpu_percent = 0.0
    cpu_count = os.cpu_count() or 1
    ram = _read_proc_memory()
    uptime_seconds = 0
    process = {}

    try:
        import psutil  # type: ignore

        cpu_percent = round(float(psutil.cpu_percent(interval=0.10)), 2)
        cpu_count = int(psutil.cpu_count(logical=True) or cpu_count)

        vm = psutil.virtual_memory()
        ram = {
            "total": int(vm.total),
            "available": int(vm.available),
            "used": int(vm.used),
            "percent": round(float(vm.percent), 2),
        }

        uptime_seconds = max(0, int(_time.time() - psutil.boot_time()))

        proc = psutil.Process(os.getpid())
        process = {
            "pid": os.getpid(),
            "ram_bytes": int(proc.memory_info().rss),
            "cpu_percent": round(float(proc.cpu_percent(interval=None)), 2),
            "threads": int(proc.num_threads()),
        }
    except Exception:
        try:
            uptime_seconds = int(float(_Path("/proc/uptime").read_text().split()[0]))
        except Exception:
            uptime_seconds = 0
        process = {
            "pid": os.getpid(),
            "ram_bytes": 0,
            "cpu_percent": 0.0,
            "threads": threading.active_count(),
        }

    try:
        disk = shutil.disk_usage(str(GUARDIAN_PROJECT_ROOT))
        disk_payload = {
            "total": int(disk.total),
            "used": int(disk.used),
            "free": int(disk.free),
            "percent": round((disk.used / disk.total * 100.0) if disk.total else 0.0, 2),
        }
    except Exception:
        disk_payload = {"total": 0, "used": 0, "free": 0, "percent": 0.0}

    try:
        load1, load5, load15 = os.getloadavg()
        load = {
            "1m": round(float(load1), 2),
            "5m": round(float(load5), 2),
            "15m": round(float(load15), 2),
        }
    except Exception:
        load = {"1m": 0.0, "5m": 0.0, "15m": 0.0}

    payload = {
        "timestamp": timestamp,
        "cpu": {
            "percent": cpu_percent,
            "count": cpu_count,
            "load": load,
        },
        "ram": ram,
        "disk": disk_payload,
        "uptime_seconds": uptime_seconds,
        "process": process,
        "platform": {
            "system": _platform.system(),
            "release": _platform.release(),
            "python": _platform.python_version(),
            "hostname": _platform.node(),
        },
    }

    _SYSTEM_HISTORY.append({
        "timestamp": timestamp,
        "cpu": cpu_percent,
        "ram": ram.get("percent", 0.0),
        "disk": disk_payload.get("percent", 0.0),
    })

    payload["history"] = list(_SYSTEM_HISTORY)
    return payload


def _format_uptime(seconds):
    seconds = max(0, int(seconds or 0))
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes, _ = divmod(seconds, 60)

    parts = []
    if days:
        parts.append(f"{days}d")
    if hours or days:
        parts.append(f"{hours}h")
    parts.append(f"{minutes}m")
    return " ".join(parts)


def _resource_bar(label, value, element_id, subtitle=""):
    return f"""
    <div class="resource-card">
        <div class="resource-head">
            <div>
                <strong>{h(label)}</strong>
                <div class="resource-subtitle">{h(subtitle)}</div>
            </div>
            <span class="resource-value" id="{h(element_id)}">{h(value)}%</span>
        </div>
        <div class="resource-track">
            <div class="resource-fill" id="{h(element_id)}Bar" style="width:{h(value)}%;"></div>
        </div>
    </div>
    """


def build_system_page():
    metrics = get_system_metrics()

    cpu = metrics["cpu"]["percent"]
    ram = metrics["ram"]["percent"]
    disk = metrics["disk"]["percent"]

    html = f"""
    <div class="ops-summary-grid">
        <div class="ops-mini-card">
            <span class="ops-mini-label">Servidor</span>
            <strong>{h(metrics['platform']['hostname'] or 'Guardian')}</strong>
            <span>{h(metrics['platform']['system'])} {h(metrics['platform']['release'])}</span>
        </div>
        <div class="ops-mini-card">
            <span class="ops-mini-label">Uptime</span>
            <strong id="systemUptime">{h(_format_uptime(metrics['uptime_seconds']))}</strong>
            <span>PID do admin: {h(metrics['process']['pid'])}</span>
        </div>
        <div class="ops-mini-card">
            <span class="ops-mini-label">Python</span>
            <strong>{h(metrics['platform']['python'])}</strong>
            <span>{h(metrics['cpu']['count'])} CPU(s) lógicas</span>
        </div>
        <div class="ops-mini-card">
            <span class="ops-mini-label">Processo Admin</span>
            <strong id="processRam">{h(human_size(metrics['process']['ram_bytes']))}</strong>
            <span id="processThreads">{h(metrics['process']['threads'])} thread(s)</span>
        </div>
    </div>

    <div class="resource-grid">
        {_resource_bar("CPU", cpu, "cpuPercent", f"Load 1m: {metrics['cpu']['load']['1m']}")}
        {_resource_bar("Memória RAM", ram, "ramPercent", f"{human_size(metrics['ram']['used'])} / {human_size(metrics['ram']['total'])}")}
        {_resource_bar("Armazenamento", disk, "diskPercent", f"{human_size(metrics['disk']['used'])} / {human_size(metrics['disk']['total'])}")}
    </div>

    <div class="monitor-grid">
        <div class="card monitor-card">
            <div class="monitor-title"><div><h2>CPU</h2><p class="muted">Histórico da utilização do processador.</p></div><strong id="cpuChartValue">{h(cpu)}%</strong></div>
            <canvas id="cpuChart" width="900" height="260"></canvas>
        </div>
        <div class="card monitor-card">
            <div class="monitor-title"><div><h2>RAM</h2><p class="muted">Uso da memória do servidor.</p></div><strong id="ramChartValue">{h(ram)}%</strong></div>
            <canvas id="ramChart" width="900" height="260"></canvas>
        </div>
        <div class="card monitor-card">
            <div class="monitor-title"><div><h2>Disco</h2><p class="muted">O disco muda mais lentamente, mas permanece monitorado.</p></div><strong id="diskChartValue">{h(disk)}%</strong></div>
            <canvas id="diskChart" width="900" height="260"></canvas>
        </div>
    </div>
    """

    css = GLOBAL_PAGE_CSS + """
    .ops-summary-grid { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:14px; margin-bottom:16px; }
    .ops-mini-card { border:1px solid var(--border); background:var(--panel-2); border-radius:14px; padding:16px; display:flex; flex-direction:column; gap:4px; }
    .ops-mini-card strong { font-size:19px; }
    .ops-mini-card span:last-child { color:var(--muted); font-size:12px; }
    .ops-mini-label { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.08em; font-weight:800; }
    .resource-grid { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:14px; margin-bottom:18px; }
    .resource-card { border:1px solid var(--border); background:var(--panel-2); border-radius:14px; padding:16px; }
    .resource-head { display:flex; align-items:center; justify-content:space-between; gap:12px; }
    .resource-value { font-weight:900; font-size:20px; }
    .resource-subtitle { color:var(--muted); font-size:12px; margin-top:3px; }
    .resource-track { height:8px; border-radius:999px; background:var(--panel-3); overflow:hidden; margin-top:14px; }
    .resource-fill { height:100%; border-radius:999px; background:linear-gradient(90deg,#2563eb,#22c55e); transition:width .3s ease; }
    .monitor-grid { display:grid; grid-template-columns:1fr; gap:18px; }
    .monitor-card canvas { width:100%; height:230px; display:block; }
    .monitor-title { display:flex; justify-content:space-between; align-items:flex-start; gap:12px; }
    .monitor-title h2 { margin:0; }
    .monitor-title strong { font-size:24px; }
    @media(max-width:1000px){ .ops-summary-grid,.resource-grid{grid-template-columns:1fr 1fr;} }
    @media(max-width:650px){ .ops-summary-grid,.resource-grid{grid-template-columns:1fr;} }
    """

    js = r"""
    (() => {
      const points = {cpu: [], ram: [], disk: []};
      const maxPoints = 60;

      function cssVar(name, fallback) {
        const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
        return v || fallback;
      }

      function draw(canvasId, values) {
        const canvas = document.getElementById(canvasId);
        if (!canvas) return;
        const rect = canvas.getBoundingClientRect();
        const ratio = window.devicePixelRatio || 1;
        canvas.width = Math.max(600, Math.floor(rect.width * ratio));
        canvas.height = Math.floor(230 * ratio);
        const ctx = canvas.getContext('2d');
        ctx.scale(ratio, ratio);
        const w = canvas.width / ratio, h = canvas.height / ratio;
        const pad = 26;

        ctx.clearRect(0, 0, w, h);
        ctx.strokeStyle = cssVar('--border', '#334155');
        ctx.lineWidth = 1;
        ctx.fillStyle = cssVar('--muted', '#94a3b8');
        ctx.font = '11px system-ui';

        [0,25,50,75,100].forEach(v => {
          const y = h - pad - (v/100)*(h-pad*2);
          ctx.beginPath(); ctx.moveTo(pad,y); ctx.lineTo(w-pad,y); ctx.stroke();
          ctx.fillText(v + '%', 2, y + 4);
        });

        if (!values.length) return;
        ctx.strokeStyle = '#3b82f6';
        ctx.lineWidth = 2.2;
        ctx.beginPath();
        values.forEach((v,i) => {
          const x = pad + (i / Math.max(1,maxPoints-1)) * (w-pad*2);
          const y = h-pad-(Math.max(0,Math.min(100,v))/100)*(h-pad*2);
          if(i===0) ctx.moveTo(x,y); else ctx.lineTo(x,y);
        });
        ctx.stroke();
      }

      function setMetric(id, value) {
        const el = document.getElementById(id);
        const bar = document.getElementById(id + 'Bar');
        if (el) el.textContent = Number(value).toFixed(1) + '%';
        if (bar) bar.style.width = Math.max(0, Math.min(100, Number(value))) + '%';
      }

      async function update() {
        try {
          const response = await fetch('/admin/api/system/metrics', {cache: 'no-store'});
          const data = await response.json();
          if (!data.ok) return;

          const m = data.metrics;
          points.cpu.push(Number(m.cpu.percent || 0));
          points.ram.push(Number(m.ram.percent || 0));
          points.disk.push(Number(m.disk.percent || 0));
          Object.values(points).forEach(arr => { while(arr.length > maxPoints) arr.shift(); });

          setMetric('cpuPercent', m.cpu.percent);
          setMetric('ramPercent', m.ram.percent);
          setMetric('diskPercent', m.disk.percent);

          document.getElementById('cpuChartValue').textContent = Number(m.cpu.percent).toFixed(1) + '%';
          document.getElementById('ramChartValue').textContent = Number(m.ram.percent).toFixed(1) + '%';
          document.getElementById('diskChartValue').textContent = Number(m.disk.percent).toFixed(1) + '%';
          document.getElementById('processRam').textContent = formatBytes(m.process.ram_bytes || 0);
          document.getElementById('processThreads').textContent = (m.process.threads || 0) + ' thread(s)';
          document.getElementById('systemUptime').textContent = formatUptime(m.uptime_seconds || 0);

          draw('cpuChart', points.cpu); draw('ramChart', points.ram); draw('diskChart', points.disk);
        } catch (err) {
          console.warn('Falha ao atualizar métricas:', err);
        }
      }

      function formatBytes(bytes) {
        let n = Number(bytes || 0), units = ['B','KB','MB','GB','TB'], i=0;
        while(n >= 1024 && i < units.length-1){n/=1024;i++;}
        return (i===0 ? Math.round(n) : n.toFixed(1)) + ' ' + units[i];
      }
      function formatUptime(sec) {
        sec = Math.max(0, Number(sec)||0);
        const d=Math.floor(sec/86400); sec%=86400;
        const h=Math.floor(sec/3600); sec%=3600;
        const m=Math.floor(sec/60);
        return (d?d+'d ':'') + (h?h+'h ':'') + m+'m';
      }

      update();
      setInterval(update, 2000);
      window.addEventListener('resize', () => {
        draw('cpuChart', points.cpu); draw('ramChart', points.ram); draw('diskChart', points.disk);
      });
    })();
    """

    return render_admin(
        title="System Monitor",
        active="system",
        page_title="System Monitor",
        page_subtitle="CPU, memória, armazenamento e saúde do servidor em tempo real.",
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": "System Monitor", "url": None},
        ],
        page_html=html,
        page_css=css,
        page_js=js,
    )


def _data_explorer_query(kind, q="", limit=100):
    like = f"%{q}%"
    rows = []

    if kind == "emails":
        if _table_exists("guardian_emails"):
            sql = """
            SELECT id, 'Produção' AS source, sender, subject, body,
                   has_pdf, has_image, has_link,
                   COALESCE(received_at, processed_at) AS created_at
            FROM guardian_emails
            """
            params = []
            if q:
                sql += " WHERE sender LIKE ? OR subject LIKE ? OR body LIKE ? "
                params.extend([like, like, like])
            sql += " ORDER BY id DESC LIMIT ?"
            params.append(limit)
            rows.extend(fetch_all(sql, tuple(params)))

        if _table_exists("training_emails"):
            sql = """
            SELECT id, 'Treinamento' AS source, sender, subject, body,
                   has_pdf, has_image, has_link, created_at
            FROM training_emails
            """
            params = []
            if q:
                sql += " WHERE sender LIKE ? OR subject LIKE ? OR body LIKE ? "
                params.extend([like, like, like])
            sql += " ORDER BY id DESC LIMIT ?"
            params.append(limit)
            rows.extend(fetch_all(sql, tuple(params)))

        rows.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
        return rows[:limit]

    if kind == "texts":
        if _table_exists("training_texts"):
            sql = """
            SELECT id, 'Treinamento' AS source, text_type AS type, text, created_at
            FROM training_texts
            """
            params = []
            if q:
                sql += " WHERE text LIKE ? OR text_type LIKE ? "
                params.extend([like, like])
            sql += " ORDER BY id DESC LIMIT ?"
            params.append(limit)
            rows.extend(fetch_all(sql, tuple(params)))
        return rows

    if kind == "files":
        if _table_exists("guardian_files"):
            columns = _table_columns_set("guardian_files")
            created_col = "created_at" if "created_at" in columns else "NULL"
            ext_col = "extension" if "extension" in columns else "NULL"
            sql = f"""
            SELECT id, 'Guardian' AS source, filename,
                   content_type, {ext_col} AS extension, file_path,
                   sha256, size_bytes, {created_col} AS created_at
            FROM guardian_files
            """
            params = []
            if q:
                sql += " WHERE filename LIKE ? OR sha256 LIKE ? "
                params.extend([like, like])
            sql += " ORDER BY id DESC LIMIT ?"
            params.append(limit)
            rows.extend(fetch_all(sql, tuple(params)))

        if _table_exists("public_uploads"):
            sql = """
            SELECT id, 'Upload público' AS source,
                   original_filename AS filename,
                   mime_type AS content_type,
                   file_ext AS extension,
                   storage_path AS file_path,
                   sha256, size_bytes, created_at
            FROM public_uploads
            """
            params = []
            if q:
                sql += " WHERE original_filename LIKE ? OR sha256 LIKE ? "
                params.extend([like, like])
            sql += " ORDER BY id DESC LIMIT ?"
            params.append(limit)
            rows.extend(fetch_all(sql, tuple(params)))

        rows.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
        return rows[:limit]

    if kind == "pdfs":
        for table, source in [("guardian_pdfs", "Produção"), ("training_pdfs", "Treinamento")]:
            if not _table_exists(table):
                continue
            fk = "email_id" if table == "guardian_pdfs" else "sample_id"
            sql = f"""
            SELECT id, '{source}' AS source, {fk} AS parent_id,
                   filename, content_type, file_path, sha256, size_bytes, created_at
            FROM {table}
            """
            params = []
            if q:
                sql += " WHERE filename LIKE ? OR sha256 LIKE ? "
                params.extend([like, like])
            sql += " ORDER BY id DESC LIMIT ?"
            params.append(limit)
            rows.extend(fetch_all(sql, tuple(params)))
        rows.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
        return rows[:limit]

    if kind == "images":
        for table, source in [("guardian_images", "Produção"), ("training_images", "Treinamento")]:
            if not _table_exists(table):
                continue
            fk = "email_id" if table == "guardian_images" else "sample_id"
            sql = f"""
            SELECT id, '{source}' AS source, {fk} AS parent_id,
                   filename, content_type, file_path, sha256, size_bytes, created_at
            FROM {table}
            """
            params = []
            if q:
                sql += " WHERE filename LIKE ? OR sha256 LIKE ? "
                params.extend([like, like])
            sql += " ORDER BY id DESC LIMIT ?"
            params.append(limit)
            rows.extend(fetch_all(sql, tuple(params)))
        rows.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
        return rows[:limit]

    if kind == "links":
        if _table_exists("guardian_links"):
            sql = "SELECT id, 'Produção' AS source, email_id AS parent_id, url, domain, created_at FROM guardian_links"
            params = []
            if q:
                sql += " WHERE url LIKE ? OR domain LIKE ? "
                params.extend([like, like])
            sql += " ORDER BY id DESC LIMIT ?"
            params.append(limit)
            rows.extend(fetch_all(sql, tuple(params)))

        if _table_exists("training_links"):
            sql = "SELECT id, 'Treinamento' AS source, sample_id AS parent_id, url, domain, created_at FROM training_links"
            params = []
            if q:
                sql += " WHERE url LIKE ? OR domain LIKE ? "
                params.extend([like, like])
            sql += " ORDER BY id DESC LIMIT ?"
            params.append(limit)
            rows.extend(fetch_all(sql, tuple(params)))

        rows.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
        return rows[:limit]

    if kind == "reports" and _table_exists("guardian_reports"):
        sql = "SELECT id, email_id, public_code, title, summary, created_at FROM guardian_reports"
        params = []
        if q:
            sql += " WHERE public_code LIKE ? OR title LIKE ? OR summary LIKE ? "
            params.extend([like, like, like])
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        return fetch_all(sql, tuple(params))

    if kind == "analyses" and _table_exists("guardian_analysis"):
        sql = "SELECT id, email_id, risk_score, confidence_score, classification, created_at FROM guardian_analysis"
        params = []
        if q:
            sql += " WHERE classification LIKE ? "
            params.append(like)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        return fetch_all(sql, tuple(params))

    return []


def _data_explorer_table(kind, rows):
    if kind == "emails":
        data = []
        for row in rows:
            preview = re.sub(r"\s+", " ", str(row.get("body") or "")).strip()
            if len(preview) > 110:
                preview = preview[:107] + "..."
            data.append([
                h(row.get("id")), h(row.get("source")),
                h(row.get("sender") or "-"), h(row.get("subject") or "-"),
                h(preview or "-"),
                bool_badge(row.get("has_pdf")), bool_badge(row.get("has_image")),
                bool_badge(row.get("has_link")), h(row.get("created_at") or "-"),
            ])
        return table_html(
            ["ID", "Origem", "Remetente", "Assunto", "Prévia", "PDF", "Imagem", "Link", "Data"],
            data,
            "Nenhum e-mail encontrado.",
        )

    if kind == "texts":
        data = []
        for row in rows:
            value = re.sub(r"\s+", " ", str(row.get("text") or "")).strip()
            if len(value) > 180:
                value = value[:177] + "..."
            data.append([h(row.get("id")), h(row.get("source")), h(row.get("type") or "-"), h(value), h(row.get("created_at") or "-")])
        return table_html(["ID", "Origem", "Tipo", "Texto", "Data"], data, "Nenhum texto encontrado.")

    if kind in {"files", "pdfs", "images"}:
        data = []
        for row in rows:
            sha = str(row.get("sha256") or "-")
            if len(sha) > 20:
                sha = sha[:20] + "..."
            data.append([
                h(row.get("id")), h(row.get("source")),
                h(row.get("filename") or "-"),
                h(row.get("content_type") or row.get("extension") or "-"),
                h(human_size(row.get("size_bytes") or 0)),
                f"<code>{h(sha)}</code>",
                h(row.get("created_at") or "-"),
            ])
        return table_html(["ID", "Origem", "Arquivo", "Tipo", "Tamanho", "SHA-256", "Data"], data, "Nenhum arquivo encontrado.")

    if kind == "links":
        data = [[h(r.get("id")), h(r.get("source")), h(r.get("parent_id") or "-"), f"<code>{h(r.get('url') or '-')}</code>", h(r.get("domain") or "-"), h(r.get("created_at") or "-")] for r in rows]
        return table_html(["ID", "Origem", "Pai", "URL", "Domínio", "Data"], data, "Nenhum link encontrado.")

    if kind == "reports":
        data = [[h(r.get("id")), h(r.get("email_id")), f"<code>{h(r.get('public_code'))}</code>", h(r.get("title") or "-"), h(r.get("summary") or "-"), h(r.get("created_at") or "-")] for r in rows]
        return table_html(["ID", "E-mail", "Código", "Título", "Resumo", "Data"], data, "Nenhum report encontrado.")

    if kind == "analyses":
        data = [[h(r.get("id")), h(r.get("email_id")), h(r.get("risk_score")), h(r.get("confidence_score")), h(r.get("classification")), h(r.get("created_at") or "-")] for r in rows]
        return table_html(["ID", "E-mail", "Risco", "Confiança", "Classificação", "Data"], data, "Nenhuma análise encontrada.")

    return table_html([], [], "Nenhum dado encontrado.")


def build_data_explorer_page():
    kind = request.args.get("kind", "emails").strip().lower()
    allowed = {"emails", "texts", "files", "pdfs", "images", "links", "reports", "analyses"}
    if kind not in allowed:
        kind = "emails"

    q = request.args.get("q", "").strip()
    limit = _safe_limit(request.args.get("limit", "100"), default=100, maximum=500)
    rows = _data_explorer_query(kind, q=q, limit=limit)

    labels = {
        "emails": "E-mails",
        "texts": "Textos",
        "files": "Arquivos",
        "pdfs": "PDFs",
        "images": "Imagens",
        "links": "Links",
        "reports": "Reports",
        "analyses": "Análises",
    }

    nav = "".join(
        f'<a class="data-tab {"active" if name == kind else ""}" href="{url_for("admin.data_explorer_page", kind=name)}">{h(label)}</a>'
        for name, label in labels.items()
    )

    html = f"""
    <div class="card">
        <div class="data-head">
            <div>
                <h2>Data Explorer</h2>
                <p class="muted">Veja dados de produção, treinamento e uploads públicos em um único lugar.</p>
            </div>
            <span class="badge muted-badge">{h(len(rows))} registro(s)</span>
        </div>

        <div class="data-tabs">{nav}</div>

        <form method="GET" class="data-filter">
            <input type="hidden" name="kind" value="{h(kind)}">
            <input name="q" value="{h(q)}" placeholder="Buscar em {h(labels[kind].lower())}...">
            <select name="limit">
                <option value="50" {'selected' if limit == 50 else ''}>50</option>
                <option value="100" {'selected' if limit == 100 else ''}>100</option>
                <option value="200" {'selected' if limit == 200 else ''}>200</option>
                <option value="500" {'selected' if limit == 500 else ''}>500</option>
            </select>
            <button class="btn btn-primary" type="submit">Buscar</button>
        </form>
    </div>

    <div class="card">
        <h2>{h(labels[kind])}</h2>
        {_data_explorer_table(kind, rows)}
    </div>
    """

    css = GLOBAL_PAGE_CSS + """
    .data-head { display:flex; align-items:flex-start; justify-content:space-between; gap:14px; }
    .data-tabs { display:flex; flex-wrap:wrap; gap:8px; margin:18px 0; }
    .data-tab { padding:9px 12px; border:1px solid var(--border); border-radius:10px; text-decoration:none; color:var(--muted); font-size:13px; font-weight:750; }
    .data-tab:hover,.data-tab.active { color:#fff; background:#2563eb; border-color:#2563eb; }
    .data-filter { display:grid; grid-template-columns:minmax(0,1fr) 110px auto; gap:10px; align-items:center; }
    @media(max-width:700px){ .data-filter{grid-template-columns:1fr;} }
    """

    return render_admin(
        title="Data Explorer",
        active="data",
        page_title="Data Explorer",
        page_subtitle="E-mails, arquivos, textos, links, análises e reports enviados ao Guardian.",
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": "Data Explorer", "url": None},
        ],
        page_html=html,
        page_css=css,
        page_js=GLOBAL_PAGE_JS,
    )


def _list_documents():
    GUARDIAN_DOCS_DIR.mkdir(parents=True, exist_ok=True)
    items = []

    for path in GUARDIAN_DOCS_DIR.iterdir():
        if not path.is_file() or path.name.startswith("."):
            continue
        try:
            stat = path.stat()
        except Exception:
            continue

        items.append({
            "name": path.name,
            "size_bytes": stat.st_size,
            "modified_at": datetime.fromtimestamp(stat.st_mtime).isoformat(timespec="seconds"),
            "extension": path.suffix.lower().lstrip("."),
        })

    items.sort(key=lambda item: item["modified_at"], reverse=True)
    return items


def build_documents_page():
    _ensure_documents_table()
    docs = _list_documents()

    rows = []
    for item in docs:
        rows.append([
            h(item["name"]),
            h(item["extension"].upper() or "-"),
            h(human_size(item["size_bytes"])),
            h(item["modified_at"]),
            f"""
            <div class="inline-actions">
                <a class="btn btn-small" target="_blank" href="{url_for('admin.document_open', filename=item['name'])}">Abrir</a>
                <form method="POST" action="{url_for('admin.document_delete')}" onsubmit="return confirm('Remover este documento?');">
                    <input type="hidden" name="filename" value="{h(item['name'])}">
                    <button class="btn btn-danger btn-small" type="submit">Remover</button>
                </form>
            </div>
            """,
        ])

    html = f"""
    <div class="card">
        <h2>Adicionar documentação</h2>
        <p class="muted">
            Os arquivos enviados aqui são gravados diretamente em
            <code>{h(str(GUARDIAN_DOCS_DIR))}</code>.
            A página pública /docs poderá listar esses documentos.
        </p>

        <form method="POST" action="{url_for('admin.documents_upload')}" enctype="multipart/form-data">
            <div class="field">
                <label>Documentos</label>
                <input type="file" name="documents" multiple required
                       accept=".pdf,.txt,.md,.doc,.docx,.odt,.ppt,.pptx,.odp,.xls,.xlsx,.ods,.csv,.json">
            </div>
            <button class="btn btn-primary" type="submit">Enviar para /docs</button>
        </form>
    </div>

    <div class="card">
        <div class="data-head">
            <div><h2>Documentos disponíveis</h2><p class="muted">{h(len(docs))} arquivo(s) no diretório.</p></div>
        </div>
        {table_html(["Arquivo", "Tipo", "Tamanho", "Atualizado", "Ações"], rows, "Nenhum documento encontrado.")}
    </div>
    """

    css = GLOBAL_PAGE_CSS + """
    .data-head{display:flex;justify-content:space-between;align-items:flex-start;gap:14px;}
    """

    return render_admin(
        title="Documentos",
        active="documents",
        page_title="Documentos",
        page_subtitle="Gerencie os documentos públicos do Guardian.",
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": "Documentos", "url": None},
        ],
        page_html=html,
        page_css=css,
        page_js=GLOBAL_PAGE_JS,
    )


def _unified_logs(level="all", source="all", q="", limit=250):
    queries = []
    params = []

    if _table_exists("admin_activity_logs"):
        queries.append("""
        SELECT
            id,
            'admin' AS source,
            NULL AS email_id,
            UPPER(COALESCE(level, 'INFO')) AS level,
            message,
            context_json AS context,
            created_at
        FROM admin_activity_logs
        """)

    if _table_exists("guardian_logs"):
        queries.append("""
        SELECT
            id,
            'guardian' AS source,
            email_id,
            UPPER(COALESCE(level, 'INFO')) AS level,
            message,
            NULL AS context,
            created_at
        FROM guardian_logs
        """)

    if not queries:
        return []

    union = " UNION ALL ".join(queries)
    clauses = []
    if level != "all":
        clauses.append("level = ?")
        params.append(level.upper())
    if source != "all":
        clauses.append("source = ?")
        params.append(source)
    if q:
        clauses.append("(message LIKE ? OR COALESCE(context, '') LIKE ?)")
        like = f"%{q}%"
        params.extend([like, like])

    sql = f"SELECT * FROM ({union})"
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)

    return fetch_all(sql, tuple(params))


def _log_badge(level):
    normalized = str(level or "INFO").upper()
    cls = {
        "ERROR": "danger",
        "CRITICAL": "danger",
        "WARNING": "warning",
        "WARN": "warning",
        "INFO": "success",
        "DEBUG": "muted-badge",
    }.get(normalized, "muted-badge")
    return f'<span class="badge {cls}">{h(normalized)}</span>'


def build_logs_page():
    level = request.args.get("level", "all").strip().lower()
    source = request.args.get("source", "all").strip().lower()
    q = request.args.get("q", "").strip()
    limit = _safe_limit(request.args.get("limit", "250"), default=250, maximum=1000)

    rows = _unified_logs(level=level, source=source, q=q, limit=limit)

    counts = {"ERROR": 0, "WARNING": 0, "INFO": 0, "DEBUG": 0}
    all_recent = _unified_logs(level="all", source="all", q="", limit=1000)
    for row in all_recent:
        lv = str(row.get("level") or "INFO").upper()
        if lv in {"CRITICAL"}:
            lv = "ERROR"
        if lv == "WARN":
            lv = "WARNING"
        counts[lv] = counts.get(lv, 0) + 1

    table_rows = []
    for row in rows:
        context = str(row.get("context") or "")
        if len(context) > 220:
            context = context[:217] + "..."
        table_rows.append([
            h(row.get("created_at") or "-"),
            _log_badge(row.get("level")),
            h(row.get("source")),
            h(row.get("email_id") or "-"),
            h(row.get("message") or ""),
            f"<code>{h(context or '-')}</code>",
        ])

    html = f"""
    <div class="stats-grid">
        {stat_card(counts.get('ERROR', 0), "Erros recentes")}
        {stat_card(counts.get('WARNING', 0), "Warnings")}
        {stat_card(counts.get('INFO', 0), "Info")}
        {stat_card(len(rows), "Exibidos")}
    </div>

    <div class="card">
        <div class="data-head">
            <div>
                <h2>Central de Logs</h2>
                <p class="muted">Logs administrativos e do motor Guardian em uma linha do tempo unificada.</p>
            </div>
            <a class="btn" href="{url_for('admin.logs_export', level=level, source=source, q=q)}">Exportar JSON</a>
        </div>

        <form method="GET" class="log-filter">
            <input name="q" value="{h(q)}" placeholder="Buscar mensagem ou contexto...">
            <select name="level">
                <option value="all" {'selected' if level == 'all' else ''}>Todos os níveis</option>
                <option value="error" {'selected' if level == 'error' else ''}>Error</option>
                <option value="warning" {'selected' if level == 'warning' else ''}>Warning</option>
                <option value="info" {'selected' if level == 'info' else ''}>Info</option>
                <option value="debug" {'selected' if level == 'debug' else ''}>Debug</option>
            </select>
            <select name="source">
                <option value="all" {'selected' if source == 'all' else ''}>Todas as fontes</option>
                <option value="guardian" {'selected' if source == 'guardian' else ''}>Guardian</option>
                <option value="admin" {'selected' if source == 'admin' else ''}>Admin</option>
            </select>
            <button class="btn btn-primary" type="submit">Filtrar</button>
        </form>
    </div>

    <div class="card">
        {table_html(["Data", "Nível", "Fonte", "E-mail", "Mensagem", "Contexto"], table_rows, "Nenhum log encontrado.")}
    </div>
    """

    css = GLOBAL_PAGE_CSS + """
    .data-head{display:flex;justify-content:space-between;align-items:flex-start;gap:14px;}
    .log-filter{display:grid;grid-template-columns:minmax(0,1fr) 160px 160px auto;gap:10px;margin-top:18px;}
    @media(max-width:850px){.log-filter{grid-template-columns:1fr 1fr;}}
    @media(max-width:550px){.log-filter{grid-template-columns:1fr;}}
    """

    return render_admin(
        title="Logs",
        active="logs",
        page_title="Central de Logs",
        page_subtitle="Eventos do Guardian, e-mails e painel administrativo.",
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": "Logs", "url": None},
        ],
        page_html=html,
        page_css=css,
        page_js=GLOBAL_PAGE_JS,
    )


# Sobrescreve a versão anterior do dashboard mantendo as rotas já registradas.
def build_dashboard_page():
    stats = get_dashboard_stats()
    metrics = get_system_metrics()
    recent_logs = _unified_logs(limit=8)

    log_rows = [
        [
            _log_badge(row.get("level")),
            h(row.get("source")),
            h(row.get("message")),
            h(row.get("created_at")),
        ]
        for row in recent_logs
    ]

    html = f"""
    <div class="stats-grid">
        {stat_card(stats["emails"], "E-mails")}
        {stat_card(stats["samples"], "Amostras")}
        {stat_card(stats["reports"], "Reports")}
        {stat_card(stats["logs"], "Eventos")}
    </div>

    <div class="resource-grid dashboard-resources">
        {_resource_bar("CPU", metrics['cpu']['percent'], "dashCpu", f"{metrics['cpu']['count']} CPU(s)")}
        {_resource_bar("RAM", metrics['ram']['percent'], "dashRam", f"{human_size(metrics['ram']['used'])} usados")}
        {_resource_bar("Disco", metrics['disk']['percent'], "dashDisk", f"{human_size(metrics['disk']['free'])} livres")}
    </div>

    <div class="quick-grid">
        <a class="quick-card" href="{url_for('admin.system_page')}"><strong>System Monitor</strong><span>CPU, RAM, disco e uptime</span></a>
        <a class="quick-card" href="{url_for('admin.data_explorer_page')}"><strong>Data Explorer</strong><span>E-mails, arquivos, textos e links</span></a>
        <a class="quick-card" href="{url_for('admin.documents_page')}"><strong>Documentos</strong><span>Gerenciar arquivos públicos em /docs</span></a>
        <a class="quick-card" href="{url_for('admin.antivirus_page')}"><strong>Guardian Antivirus</strong><span>YARA, hashes, assinaturas e testes</span></a>
        <a class="quick-card" href="{url_for('admin.logs_page')}"><strong>Logs</strong><span>Erros, eventos e auditoria</span></a>
    </div>

    <div class="card">
        <h2>Atividade recente</h2>
        {table_html(["Nível", "Fonte", "Mensagem", "Data"], log_rows, "Nenhum evento registrado.")}
    </div>
    """

    css = GLOBAL_PAGE_CSS + """
    .resource-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;margin-bottom:18px;}
    .resource-card{border:1px solid var(--border);background:var(--panel-2);border-radius:14px;padding:16px;}
    .resource-head{display:flex;align-items:center;justify-content:space-between;gap:12px;}
    .resource-value{font-weight:900;font-size:20px;}
    .resource-subtitle{color:var(--muted);font-size:12px;margin-top:3px;}
    .resource-track{height:8px;border-radius:999px;background:var(--panel-3);overflow:hidden;margin-top:14px;}
    .resource-fill{height:100%;border-radius:999px;background:linear-gradient(90deg,#2563eb,#22c55e);}
    .quick-grid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:14px;margin-bottom:18px;}
    .quick-card{display:flex;flex-direction:column;gap:5px;text-decoration:none;border:1px solid var(--border);background:var(--panel-2);border-radius:14px;padding:17px;color:inherit;transition:.18s ease;}
    .quick-card:hover{transform:translateY(-2px);border-color:#3b82f6;}
    .quick-card span{color:var(--muted);font-size:12px;}
    @media(max-width:1000px){.quick-grid{grid-template-columns:1fr 1fr;}.resource-grid{grid-template-columns:1fr;}}
    @media(max-width:600px){.quick-grid{grid-template-columns:1fr;}}
    """

    return render_admin(
        title="Dashboard",
        active="dashboard",
        page_title="Guardian Operations",
        page_subtitle="Visão operacional do sistema, dados e recursos do servidor.",
        breadcrumbs=[
            {"label": "Admin", "url": url_for("admin.dashboard")},
            {"label": "Dashboard", "url": None},
        ],
        actions=[
            {"label": "Data Explorer", "url": url_for("admin.data_explorer_page"), "type": "primary"},
            {"label": "System Monitor", "url": url_for("admin.system_page"), "type": "success"},
        ],
        page_html=html,
        page_css=css,
        page_js=GLOBAL_PAGE_JS,
    )


@admin_bp.route("/system")
@login_required
def system_page():
    return build_system_page()


@admin_bp.route("/api/system/metrics")
@login_required
def system_metrics_api():
    return _jsonify({"ok": True, "metrics": get_system_metrics()})


@admin_bp.route("/data")
@login_required
def data_explorer_page():
    return build_data_explorer_page()


@admin_bp.route("/documents")
@login_required
def documents_page():
    return build_documents_page()


@admin_bp.route("/documents/upload", methods=["POST"])
@login_required
def documents_upload():
    _ensure_documents_table()
    GUARDIAN_DOCS_DIR.mkdir(parents=True, exist_ok=True)

    files = request.files.getlist("documents")
    saved = 0
    errors = []

    for file in files:
        if not file or not file.filename:
            continue

        original = file.filename
        filename = _safe_document_name(original)
        extension = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""

        if extension not in GUARDIAN_DOC_EXTENSIONS:
            errors.append(f"{original}: extensão não permitida")
            continue

        target = GUARDIAN_DOCS_DIR / filename

        # Evita sobrescrever silenciosamente documentos já existentes.
        if target.exists():
            stem = target.stem
            suffix = target.suffix
            filename = f"{stem}_{datetime.now().strftime('%Y%m%d_%H%M%S')}{suffix}"
            target = GUARDIAN_DOCS_DIR / filename

        payload = file.read()
        target.write_bytes(payload)
        digest = sha256_bytes(payload)

        conn = get_conn()
        cur = conn.cursor()
        cur.execute("""
        INSERT INTO admin_documents (
            filename, original_filename, mime_type,
            size_bytes, sha256, storage_path, uploaded_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            filename,
            original,
            file.content_type or _mimetypes.guess_type(filename)[0] or "application/octet-stream",
            len(payload),
            digest,
            str(target),
            now(),
        ))
        conn.commit()
        conn.close()

        admin_log("INFO", "Documento enviado para /docs.", {
            "filename": filename,
            "original_filename": original,
            "path": str(target),
            "sha256": digest,
        })
        saved += 1

    if saved:
        flash(f"{saved} documento(s) enviado(s) para {GUARDIAN_DOCS_DIR}.", "success")
    if errors:
        flash("Alguns arquivos foram ignorados: " + "; ".join(errors[:5]), "error")

    return redirect(url_for("admin.documents_page"))


@admin_bp.route("/documents/open/<path:filename>")
@login_required
def document_open(filename):
    safe = _safe_document_name(filename)
    return _send_from_directory(str(GUARDIAN_DOCS_DIR), safe, as_attachment=False)


@admin_bp.route("/documents/delete", methods=["POST"])
@login_required
def document_delete():
    filename = _safe_document_name(request.form.get("filename", ""))
    target = (GUARDIAN_DOCS_DIR / filename).resolve()

    try:
        docs_root = GUARDIAN_DOCS_DIR.resolve()
        if target.parent != docs_root:
            raise ValueError("Caminho inválido.")

        if not target.exists() or not target.is_file():
            flash("Documento não encontrado.", "error")
            return redirect(url_for("admin.documents_page"))

        target.unlink()
        admin_log("WARNING", "Documento removido de /docs.", {"filename": filename})
        flash("Documento removido.", "success")
    except Exception as exc:
        admin_log("ERROR", "Erro ao remover documento.", {"filename": filename, "error": repr(exc)})
        flash(f"Erro ao remover documento: {exc}", "error")

    return redirect(url_for("admin.documents_page"))


@admin_bp.route("/logs/export")
@login_required
def logs_export():
    level = request.args.get("level", "all").strip().lower()
    source = request.args.get("source", "all").strip().lower()
    q = request.args.get("q", "").strip()

    rows = _unified_logs(level=level, source=source, q=q, limit=5000)
    payload = json.dumps(rows, indent=2, ensure_ascii=False)

    return _Response(
        payload,
        mimetype="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="guardian_logs_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json"'
        },
    )


# ==========================================================
# GUARDIAN INTELLIGENCE - ANALYSES / CAMPAIGNS / LIVE
# ==========================================================

def _duration_label(value):
    try:
        ms = float(value or 0)
    except Exception:
        ms = 0
    if ms >= 1000:
        return f"{ms / 1000:.2f}s"
    return f"{ms:.0f}ms"


def build_analyses_page():
    init_intelligence_tables()
    runs = list_analysis_runs(limit=300)
    completed = [r for r in runs if r.get("status") == "completed"]
    durations = sorted(float(r.get("duration_ms") or 0) for r in completed if r.get("duration_ms") is not None)
    avg = sum(durations) / len(durations) if durations else 0
    p95 = durations[min(len(durations) - 1, int(len(durations) * .95))] if durations else 0
    success = (len(completed) / len(runs) * 100) if runs else 0

    rows = []
    for run in runs:
        risk = run.get("risk_score")
        risk_text = f"{float(risk):.1f}/10" if risk is not None else "-"
        rows.append([
            h(run.get("id")),
            h(run.get("source_type") or "-"),
            h(run.get("classification") or run.get("status") or "-"),
            h(risk_text),
            h(_duration_label(run.get("duration_ms"))),
            h(run.get("created_at") or "-"),
            f'<a class="btn btn-small" href="{url_for("admin.analysis_run_detail", run_id=run["id"])}">Detalhes</a>',
        ])

    content = f"""
    <div class="stats-grid">
        {stat_card(len(runs), "Análises recentes")}
        {stat_card(f"{success:.1f}%", "Sucesso")}
        {stat_card(_duration_label(avg), "Tempo médio")}
        {stat_card(_duration_label(p95), "P95")}
    </div>
    <div class="card">
        <div class="ops-section-head"><div><h2>Histórico de análises</h2><p class="muted">Cada execução registra resultado, origem, tempo total e etapas medidas.</p></div></div>
        {table_html(["ID", "Tipo", "Resultado", "Risco", "Tempo", "Data", "Ação"], rows, "Nenhuma análise registrada.")}
    </div>
    """
    return render_admin(
        title="Análises", active="analyses", page_title="Histórico de Análises",
        page_subtitle="Resultados, performance e rastreabilidade das análises realizadas pelo Guardian.",
        breadcrumbs=[{"label":"Admin","url":url_for("admin.dashboard")},{"label":"Análises","url":None}],
        page_html=content, page_css=GLOBAL_PAGE_CSS + ".ops-section-head{display:flex;justify-content:space-between;align-items:flex-start;gap:16px}", page_js=GLOBAL_PAGE_JS,
    )


@admin_bp.route("/analyses/<int:run_id>")
@login_required
def analysis_run_detail(run_id):
    run = get_analysis_run(run_id)
    if not run:
        flash("Análise não encontrada.", "error")
        return redirect(url_for("admin.analyses_page"))

    step_rows = []
    for step in run.get("steps", []):
        step_rows.append([
            h(step.get("step")), h(step.get("status")), h(_duration_label(step.get("duration_ms"))),
            f'<code>{h(step.get("details_json") or "-")}</code>',
        ])
    explanation = json_loads_safe(run.get("score_explanation_json"), {})
    positive = explanation.get("positive") or []
    score_rows = []
    for item in positive[:30]:
        score_rows.append([
            h(item.get("label")), h(item.get("type")), h(item.get("confidence")),
            f'<strong>{float(item.get("weighted_delta") or 0):+.2f}</strong>', h(item.get("description") or ""),
        ])

    content = f"""
    <div class="stats-grid">
      {stat_card(run.get('id'), 'Run ID')}
      {stat_card(run.get('source_type'), 'Origem')}
      {stat_card(run.get('classification') or run.get('status'), 'Resultado')}
      {stat_card(_duration_label(run.get('duration_ms')), 'Tempo total')}
    </div>
    <div class="card"><h2>Timeline da análise</h2>{table_html(['Etapa','Status','Tempo','Detalhes'], step_rows, 'Nenhuma etapa individual registrada.')}</div>
    <div class="card"><h2>Composição do score</h2><p class="muted">Contribuições ponderadas por risco × confiança.</p>{table_html(['Evidência','Tipo','Confiança','Delta','Descrição'], score_rows, 'Score detalhado indisponível.')}</div>
    """
    return render_admin(title=f"Análise #{run_id}", active="analyses", page_title=f"Análise #{run_id}", page_subtitle="Timeline e explicabilidade da execução.", breadcrumbs=[{"label":"Admin","url":url_for("admin.dashboard")},{"label":"Análises","url":url_for("admin.analyses_page")},{"label":f"#{run_id}","url":None}], actions=[{"label":"Voltar","url":url_for("admin.analyses_page"),"type":"primary"}], page_html=content, page_css=GLOBAL_PAGE_CSS, page_js=GLOBAL_PAGE_JS)


def build_campaigns_page():
    init_intelligence_tables()
    rows_db = fetch_all("""
        SELECT id, public_code, name, status, target_brand, risk_score, emails_total,
               first_seen_at, last_seen_at, updated_at
        FROM guardian_campaigns ORDER BY last_seen_at DESC, id DESC LIMIT 200
    """)
    rows = []
    for item in rows_db:
        status = str(item.get("status") or "candidate")
        status_html = '<span class="badge success">Ativa</span>' if status == 'active' else '<span class="badge warning">Candidata</span>'
        rows.append([
            h(item.get("id")), f'<code>{h(item.get("public_code"))}</code>', h(item.get("name")),
            status_html, h(item.get("target_brand") or "-"), h(item.get("emails_total") or 0),
            h(f"{float(item.get('risk_score') or 0):.1f}/10"), h(item.get("last_seen_at") or "-"),
            f'<a class="btn btn-small" href="{url_for("admin.campaign_detail", campaign_id=item["id"])}">Abrir</a>',
        ])
    content = f"""
    <div class="stats-grid">
      {stat_card(sum(1 for i in rows_db if i.get('status') == 'active'), 'Campanhas ativas')}
      {stat_card(sum(1 for i in rows_db if i.get('status') == 'candidate'), 'Candidatas')}
      {stat_card(CAMPAIGN_MIN_EMAILS, 'Mínimo de e-mails')}
      {stat_card(sum(int(i.get('emails_total') or 0) for i in rows_db), 'E-mails correlacionados')}
    </div>
    <div class="card"><h2>Campaign Intelligence</h2><p class="muted">O Guardian publica uma campanha quando pelo menos {CAMPAIGN_MIN_EMAILS} e-mails únicos atingem a similaridade configurada.</p>{table_html(['ID','Código','Nome','Status','Marca','Casos','Risco','Última atividade','Ação'], rows, 'Nenhuma campanha detectada.')}</div>
    """
    return render_admin(title="Campanhas", active="campaigns", page_title="Campaign Intelligence", page_subtitle="Correlação automática de e-mails semelhantes e indicadores recorrentes.", breadcrumbs=[{"label":"Admin","url":url_for("admin.dashboard")},{"label":"Campanhas","url":None}], page_html=content, page_css=GLOBAL_PAGE_CSS, page_js=GLOBAL_PAGE_JS)


@admin_bp.route("/campaigns/<int:campaign_id>")
@login_required
def campaign_detail(campaign_id):
    campaign = fetch_one("SELECT * FROM guardian_campaigns WHERE id=?", (campaign_id,))
    if not campaign:
        flash("Campanha não encontrada.", "error")
        return redirect(url_for("admin.campaigns"))
    members = fetch_all("""
        SELECT gcm.email_id, gcm.similarity_score, gcm.matched_features_json,
               ge.sender, ge.subject, ge.received_at,
               (SELECT ga.risk_score FROM guardian_analysis ga WHERE ga.email_id=ge.id ORDER BY ga.id DESC LIMIT 1) AS risk_score
        FROM guardian_campaign_members gcm
        JOIN guardian_emails ge ON ge.id=gcm.email_id
        WHERE gcm.campaign_id=? ORDER BY ge.id DESC
    """, (campaign_id,))
    rows = [[h(m.get('email_id')), h(m.get('sender') or '-'), h(m.get('subject') or '-'), h(f"{float(m.get('similarity_score') or 0)*100:.1f}%"), h(f"{float(m.get('risk_score') or 0):.1f}/10"), h(m.get('received_at') or '-')] for m in members]
    content = f"""
    <div class="stats-grid">{stat_card(campaign.get('emails_total'),'Casos')}{stat_card(campaign.get('target_brand') or '-','Marca')}{stat_card(f"{float(campaign.get('risk_score') or 0):.1f}/10",'Risco médio')}{stat_card(campaign.get('status'),'Status')}</div>
    <div class="card"><h2>{h(campaign.get('name'))}</h2><p class="muted">Código público: <code>{h(campaign.get('public_code'))}</code></p>{table_html(['Email ID','Remetente','Assunto','Similaridade','Risco','Recebido'], rows, 'Nenhum membro.')}</div>
    """
    return render_admin(title="Campanha", active="campaigns", page_title=h(campaign.get('name')), page_subtitle="Membros e similaridade da campanha.", breadcrumbs=[{"label":"Admin","url":url_for("admin.dashboard")},{"label":"Campanhas","url":url_for("admin.campaigns")},{"label":f"#{campaign_id}","url":None}], page_html=content, page_css=GLOBAL_PAGE_CSS, page_js=GLOBAL_PAGE_JS)


@admin_bp.route("/live")
@login_required
def admin_live_page():
    events = recent_events("admin", limit=50)
    initial = json.dumps(events, ensure_ascii=False).replace("</", "<\\/")
    content = """
    <div class="card live-admin-shell">
      <div class="live-admin-head"><div><span class="live-admin-dot"></span><strong> Guardian Event Stream</strong></div><span id="adminLiveStatus">Conectando…</span></div>
      <div id="adminLiveEvents" class="live-admin-events"></div>
    </div>
    """
    css = GLOBAL_PAGE_CSS + """
    .live-admin-shell{padding:0;overflow:hidden;background:#08111f;border-color:#1d3557}.live-admin-head{display:flex;justify-content:space-between;padding:16px 18px;border-bottom:1px solid #1d3557;color:#91a8c7;font-size:12px}.live-admin-dot{display:inline-block;width:8px;height:8px;background:#22c55e;border-radius:50%;box-shadow:0 0 0 6px rgba(34,197,94,.12)}.live-admin-events{height:620px;overflow:auto;padding:12px 18px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:#dce9fb}.live-admin-event{display:grid;grid-template-columns:90px 160px minmax(0,1fr);gap:12px;padding:10px 0;border-bottom:1px solid rgba(145,168,199,.12)}.live-admin-event time{color:#647f9f}.live-admin-event b{color:#65a7ff;font-weight:700}
    """
    js = f"""
    const initialEvents={initial};
    (function(){{const root=document.getElementById('adminLiveEvents'),status=document.getElementById('adminLiveStatus');function add(type,payload,created){{const d=document.createElement('div');d.className='live-admin-event';const date=new Date(created||payload?.created_at||Date.now());d.innerHTML=`<time>${{date.toLocaleTimeString('pt-BR')}}</time><b>${{String(type).replaceAll('_',' ')}}</b><span>${{payload?.message||JSON.stringify(payload||{{}})}}</span>`;root.appendChild(d);while(root.children.length>150)root.removeChild(root.firstChild);root.scrollTop=root.scrollHeight;}}initialEvents.forEach(e=>add(e.event_type,e.payload,e.created_at));if(window.io){{const socket=io('/admin',{{transports:['websocket','polling']}});socket.on('connect',()=>status.textContent='Conectado');socket.on('disconnect',()=>status.textContent='Reconectando…');['email_received','analysis_step','analysis_finished','report_generated','campaign_match','campaign_created'].forEach(name=>socket.on(name,p=>add(name,p)));}}else status.textContent='Histórico apenas';}})();
    """
    return render_admin(title="Live", active="live", page_title="Guardian Live", page_subtitle="Eventos técnicos em tempo real do pipeline de análise.", breadcrumbs=[{"label":"Admin","url":url_for("admin.dashboard")},{"label":"Live","url":None}], page_html=content, page_css=css, page_js=js, extra_head='<script src="https://cdn.socket.io/4.8.1/socket.io.min.js"></script>')
