"""Diagnóstico local do Guardian AI.

Uso:
    python guardian_diagnostics.py
    python guardian_diagnostics.py --check-email

O teste de e-mail apenas autentica e encerra a conexão; nenhuma mensagem é enviada.
"""

from __future__ import annotations

import argparse
import imaplib
import json
import os
import smtplib
import sqlite3
import sys
from pathlib import Path
from typing import Any, Dict

from dotenv import load_dotenv

load_dotenv(os.getenv("GUARDIAN_ENV_PATH") or None)

MODULE_ROOT = Path(__file__).resolve().parent
ROOT = Path(
    os.getenv(
        "GUARDIAN_PROJECT_ROOT",
        str(
            MODULE_ROOT.parent
            if (MODULE_ROOT.parent / "Templates").exists()
            else MODULE_ROOT
        ),
    )
).resolve()
DB_PATH = Path(os.getenv("GUARDIAN_DB_PATH", str(ROOT / "guardian.db"))).resolve()
MODELS_DIR = Path(os.getenv("GUARDIAN_MODELS_DIR", str(ROOT / "Models"))).resolve()


def check_import(name: str) -> Dict[str, Any]:
    try:
        __import__(name)
        return {"ok": True}
    except Exception as exc:
        return {"ok": False, "error": repr(exc)}


def check_db() -> Dict[str, Any]:
    try:
        from db import init_db

        from guardian_db_extensions import init_intelligence_tables

        init_db()
        init_intelligence_tables()
        conn = sqlite3.connect(DB_PATH)
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        counts = {
            table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in (
                "guardian_emails",
                "guardian_email_fingerprints",
                "guardian_campaigns",
                "guardian_submissions",
            )
            if table in tables
        }
        conn.close()

        required = {
            "guardian_emails",
            "guardian_reports",
            "training_samples",
            "training_texts",
            "training_pdfs",
            "reputation_domains",
            "guardian_files",
            "guardian_email_fingerprints",
            "guardian_campaigns",
            "guardian_campaign_members",
            "guardian_submissions",
            "guardian_message_identities",
            "guardian_email_headers",
        }
        missing = sorted(required - tables)
        return {
            "ok": not missing,
            "path": str(DB_PATH),
            "missing_tables": missing,
            "table_count": len(tables),
            "counts": counts,
        }
    except Exception as exc:
        return {"ok": False, "path": str(DB_PATH), "error": repr(exc)}


def check_model(family: str) -> Dict[str, Any]:
    current_path = MODELS_DIR / family / "current.json"
    if not current_path.exists():
        return {"ok": True, "status": "not_trained", "current_json": str(current_path)}

    try:
        payload = json.loads(current_path.read_text(encoding="utf-8"))
        version = payload.get("version")
        enabled = payload.get("enabled", True)
        model_path = MODELS_DIR / family / str(version)
        required_files = ["config.json"]
        missing = [name for name in required_files if not (model_path / name).exists()]
        return {
            "ok": bool(version) and model_path.exists() and not missing,
            "status": "active" if enabled else "disabled",
            "version": version,
            "path": str(model_path),
            "missing_files": missing,
        }
    except Exception as exc:
        return {"ok": False, "error": repr(exc), "current_json": str(current_path)}


def check_templates() -> Dict[str, Any]:
    from email_report_renderer import DEFAULT_TEMPLATE_DIR

    template_root = ROOT / (
        "Templates" if (ROOT / "Templates").exists() else "templates"
    )
    public_template = template_root / "public" / "base.html"
    email_html = Path(DEFAULT_TEMPLATE_DIR) / "guardian_report.html"
    email_text = Path(DEFAULT_TEMPLATE_DIR) / "guardian_report.txt"
    return {
        "ok": public_template.exists(),
        "public_base": str(public_template),
        "public_base_exists": public_template.exists(),
        "email_html_exists": email_html.exists(),
        "email_text_exists": email_text.exists(),
        "note": "Os templates de e-mail são criados automaticamente pelo coletor.",
    }


def check_email_login() -> Dict[str, Any]:
    user = os.getenv("EMAIL_USER") or os.getenv("email_user")
    password = os.getenv("EMAIL_PASS") or os.getenv("pass_user")
    if not user or not password:
        return {"ok": False, "error": "EMAIL_USER e EMAIL_PASS não configurados."}

    result: Dict[str, Any] = {"ok": True, "imap": {}, "smtp": {}}

    try:
        host = os.getenv("EMAIL_HOST", "imap.gmail.com")
        port = int(os.getenv("EMAIL_PORT", "993"))
        mail = imaplib.IMAP4_SSL(host, port, timeout=30)
        mail.login(user, password)
        mail.logout()
        result["imap"] = {"ok": True, "host": host, "port": port}
    except Exception as exc:
        result["ok"] = False
        result["imap"] = {"ok": False, "error": repr(exc)}

    try:
        host = os.getenv("SMTP_HOST", "smtp.gmail.com")
        port = int(os.getenv("SMTP_SSL_PORT", "465"))
        with smtplib.SMTP_SSL(host, port, timeout=30) as smtp:
            smtp.login(user, password)
        result["smtp"] = {"ok": True, "host": host, "port": port}
    except Exception as exc:
        result["ok"] = False
        result["smtp"] = {"ok": False, "error": repr(exc)}

    return result


def check_scoring():
    try:
        from guardian_scoring import weights_config, VERSION

        return {
            "ok": True,
            "version": VERSION,
            "base_weights": weights_config(),
            "calibrated": False,
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def main() -> int:
    parser = argparse.ArgumentParser(description="Diagnóstico do Guardian AI")
    parser.add_argument(
        "--check-email", action="store_true", help="Testa login IMAP e SMTP"
    )
    args = parser.parse_args()

    report: Dict[str, Any] = {
        "python": {
            "ok": sys.version_info >= (3, 10),
            "version": sys.version.split()[0],
        },
        "database": check_db(),
        "templates": check_templates(),
        "models": {
            "email_bert": check_model("email_bert"),
            "pdf_bert": check_model("pdf_bert"),
        },
        "imports": {
            name: check_import(name)
            for name in [
                "flask",
                "dotenv",
                "requests",
                "bs4",
                "fitz",
                "sklearn",
                "torch",
                "transformers",
                "campaign_engine",
                "guardian_submission_service",
                "guardian_scoring",
                "email_header_analyzer",
                "realtime_events",
            ]
        },
        "email_configured": bool(
            (os.getenv("EMAIL_USER") or os.getenv("email_user"))
            and (os.getenv("EMAIL_PASS") or os.getenv("pass_user"))
        ),
        "adaptive_scoring": check_scoring(),
    }

    if args.check_email:
        report["email_login"] = check_email_login()

    print(json.dumps(report, indent=2, ensure_ascii=False))

    critical_ok = (
        report["python"]["ok"]
        and report["database"]["ok"]
        and report["adaptive_scoring"]["ok"]
        and all(
            report["imports"][n]["ok"]
            for n in (
                "campaign_engine",
                "guardian_submission_service",
                "guardian_scoring",
            )
        )
    )
    return 0 if critical_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
