from __future__ import annotations

import logging
import os
import sys
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, jsonify, redirect, url_for
from werkzeug.middleware.proxy_fix import ProxyFix


ADMIN_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = Path(
    os.getenv("GUARDIAN_PROJECT_ROOT", str(ADMIN_ROOT.parent))
).expanduser().resolve()

MODULES_ROOT = PROJECT_ROOT / "modules"
TEMPLATES_ROOT = PROJECT_ROOT / "templates"
STATIC_ROOT = PROJECT_ROOT / "static"
STORAGE_ROOT = PROJECT_ROOT / "storage"
DOCS_ROOT = PROJECT_ROOT / "docs"

for directory in (PROJECT_ROOT, MODULES_ROOT):
    directory_str = str(directory)
    if directory_str not in sys.path:
        sys.path.insert(0, directory_str)

ENV_PATH = Path(
    os.getenv("GUARDIAN_ENV_PATH", str(PROJECT_ROOT / ".env"))
).expanduser()

if ENV_PATH.exists():
    load_dotenv(ENV_PATH, override=False)

LOG_LEVEL = os.getenv("GUARDIAN_LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("guardian.admin")

from .admin_routes import admin_bp
from .admin_security import init_admin_security

from db import init_db
from guardian_db_extensions import init_intelligence_tables
from realtime_events import init_socketio, socketio


def env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def env_int(
    name: str,
    default: int,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default

    if minimum is not None:
        value = max(value, minimum)

    if maximum is not None:
        value = min(value, maximum)

    return value


def create_admin_app() -> Flask:
    logger.info("Inicializando Guardian Admin")

    upload_folder = Path(
        os.getenv(
            "GUARDIAN_ADMIN_UPLOAD_FOLDER",
            str(STORAGE_ROOT / "uploads"),
        )
    ).expanduser().resolve()

    docs_folder = Path(
        os.getenv(
            "GUARDIAN_DOCS_DIR",
            str(DOCS_ROOT),
        )
    ).expanduser().resolve()

    upload_folder.mkdir(parents=True, exist_ok=True)
    docs_folder.mkdir(parents=True, exist_ok=True)
    STORAGE_ROOT.mkdir(parents=True, exist_ok=True)
    (STORAGE_ROOT / "guardian_antivirus" / "imports").mkdir(parents=True, exist_ok=True)
    (STORAGE_ROOT / "guardian_antivirus" / "admin_tests").mkdir(parents=True, exist_ok=True)

    app = Flask(
        __name__,
        template_folder=str(TEMPLATES_ROOT),
        static_folder=str(STATIC_ROOT),
        static_url_path="/static",
    )

    secret_key = os.getenv("GUARDIAN_SECRET_KEY", "").strip()
    debug = env_bool("GUARDIAN_ADMIN_DEBUG", False)

    if not secret_key:
        if debug:
            logger.warning(
                "GUARDIAN_SECRET_KEY não configurada; usando chave temporária."
            )
            secret_key = "guardian-development-only-replace-before-production"
        else:
            raise RuntimeError(
                "GUARDIAN_SECRET_KEY não está configurada no .env."
            )

    app.config.update(
        SECRET_KEY=secret_key,
        SESSION_COOKIE_NAME="guardian_admin_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=env_bool(
            "GUARDIAN_SESSION_COOKIE_SECURE",
            True,
        ),
        SESSION_COOKIE_SAMESITE="Strict",
        PERMANENT_SESSION_LIFETIME=timedelta(
            minutes=env_int(
                "GUARDIAN_ADMIN_SESSION_MINUTES",
                30,
                minimum=5,
                maximum=1440,
            )
        ),
        PREFERRED_URL_SCHEME="https",
        UPLOAD_FOLDER=str(upload_folder),
        MAX_CONTENT_LENGTH=env_int(
            "GUARDIAN_ADMIN_MAX_CONTENT_LENGTHS",
            1000 * 1024 * 1024,
            minimum=1024 * 1024,
        ),
    )

    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=1,
        x_proto=1,
        x_host=1,
        x_port=1,
    )

    init_db()
    init_intelligence_tables()
    init_admin_security(app)
    app.register_blueprint(admin_bp)
    init_socketio(app)

    @app.route("/")
    def index():
        return redirect(url_for("admin.dashboard"))

    @app.route("/admin/health")
    def admin_health():
        return jsonify(
            {
                "status": "ok",
                "service": "guardian-admin",
            }
        )

    @app.errorhandler(413)
    def payload_too_large(_error):
        return (
            jsonify(
                {
                    "error": "payload_too_large",
                    "message": "O arquivo enviado excede o limite permitido.",
                }
            ),
            413,
        )

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        )
        response.headers.setdefault(
            "Cross-Origin-Opener-Policy",
            "same-origin",
        )
        return response

    logger.info("Guardian Admin inicializado")
    logger.info("Project root: %s", PROJECT_ROOT)
    logger.info("Templates: %s", TEMPLATES_ROOT)
    logger.info("Static: %s", STATIC_ROOT)

    return app


app = create_admin_app()


if __name__ == "__main__":
    host = os.getenv("GUARDIAN_ADMIN_HOST", "127.0.0.1")
    port = env_int(
        "GUARDIAN_ADMIN_PORT",
        5001,
        minimum=1,
        maximum=65535,
    )
    debug = env_bool("GUARDIAN_ADMIN_DEBUG", False)

    if socketio is not None:
        socketio.run(
            app,
            host=host,
            port=port,
            debug=debug,
            allow_unsafe_werkzeug=debug,
        )
    else:
        app.run(
            host=host,
            port=port,
            debug=debug,
        )
