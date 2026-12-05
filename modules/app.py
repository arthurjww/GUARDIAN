import os
import sys
import threading
from pathlib import Path

from dotenv import load_dotenv

MODULE_ROOT = Path(__file__).resolve().parent
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))
PROJECT_ROOT = Path(
    os.getenv(
        "GUARDIAN_PROJECT_ROOT",
        str(MODULE_ROOT.parent if MODULE_ROOT.name == "modules" else MODULE_ROOT),
    )
).resolve()
ENV_PATH = os.getenv("GUARDIAN_ENV_PATH", "").strip()
load_dotenv(ENV_PATH or (PROJECT_ROOT / ".env"), override=False)

from flask import Flask, jsonify, request
from werkzeug.middleware.proxy_fix import ProxyFix

DEFAULT_DB_PATH = os.getenv("GUARDIAN_DB_PATH", str(PROJECT_ROOT / "guardian.db"))
os.environ.setdefault("GUARDIAN_DB_PATH", DEFAULT_DB_PATH)

from public_routes import public_bp, render_public_page
from api_routes import api_bp, init_api_database
from db import init_db
from guardian_db_extensions import init_intelligence_tables
from realtime_events import init_socketio, socketio

_imap_thread_started = False


def start_imap_collector_once():
    """Compatibilidade local. Em VPS, prefira guardian-imap.service separado."""
    global _imap_thread_started
    if os.getenv("GUARDIAN_START_IMAP", "0") != "1" or _imap_thread_started:
        return
    if (
        os.getenv("FLASK_DEBUG", "0") == "1"
        and os.getenv("WERKZEUG_RUN_MAIN") != "true"
    ):
        return

    def runner():
        try:
            from imap_collector import main as imap_main

            imap_main()
        except Exception as exc:
            print("[GUARDIAN] Erro ao iniciar IMAP collector:", repr(exc))

    threading.Thread(target=runner, name="guardian-imap-collector", daemon=True).start()
    _imap_thread_started = True


def create_app():
    app = Flask(
        __name__, static_folder=str(PROJECT_ROOT / "static"), static_url_path="/static"
    )
    app.config["SECRET_KEY"] = os.getenv(
        "GUARDIAN_SECRET_KEY", os.getenv("SECRET_KEY", "guardian-public-dev-key")
    )
    app.config["SESSION_COOKIE_NAME"] = "guardian_public_session"
    app.config["MAX_CONTENT_LENGTH"] = int(
        os.getenv("MAX_CONTENT_LENGTH", str(32 * 1024 * 1024))
    )
    app.config["UPLOAD_FOLDER"] = os.getenv(
        "UPLOAD_FOLDER", str(PROJECT_ROOT / "storage" / "public_uploads")
    )
    app.config["GUARDIAN_DB_PATH"] = DEFAULT_DB_PATH

    # Quando Nginx é o único proxy na frente do Flask, confie exatamente em um hop.
    if os.getenv("GUARDIAN_TRUST_PROXY", "1") == "1":
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1)

    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(DEFAULT_DB_PATH)), exist_ok=True)

    init_db()
    init_api_database(DEFAULT_DB_PATH)
    init_intelligence_tables()

    app.register_blueprint(public_bp)
    app.register_blueprint(api_bp, url_prefix="/api")
    init_socketio(app)
    start_imap_collector_once()

    @app.after_request
    def public_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault(
            "Referrer-Policy", "strict-origin-when-cross-origin"
        )
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        if os.getenv("GUARDIAN_HSTS", "1") == "1":
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response

    @app.errorhandler(404)
    def not_found(error):
        if request.path.startswith("/api"):
            return (
                jsonify(
                    {
                        "ok": False,
                        "error": "not_found",
                        "message": "Endpoint não encontrado.",
                    }
                ),
                404,
            )
        return (
            render_public_page(
                title="Página não encontrada — Guardian AI",
                description="A página solicitada não foi encontrada.",
                active="",
                html="""<section class="guardian-section"><div class="guardian-container"><div class="guardian-card guardian-reveal" style="padding:42px;text-align:center;"><div class="guardian-kicker"><span class="guardian-kicker-dot"></span>Erro 404</div><h1 class="guardian-title" style="font-size:52px;">Página não encontrada</h1><p class="guardian-subtitle" style="margin-left:auto;margin-right:auto;">O endereço acessado não existe ou foi movido.</p><div style="margin-top:28px;"><a href="/" class="guardian-btn guardian-btn-primary">Voltar para o início</a></div></div></div></section>""",
            ),
            404,
        )

    @app.errorhandler(413)
    def file_too_large(error):
        if request.path.startswith("/api"):
            return (
                jsonify(
                    {
                        "ok": False,
                        "error": "file_too_large",
                        "message": "O arquivo enviado é muito grande.",
                    }
                ),
                413,
            )
        return (
            render_public_page(
                title="Arquivo muito grande — Guardian AI",
                description="O arquivo enviado ultrapassa o limite permitido.",
                active="start",
                html="""<section class="guardian-section"><div class="guardian-container"><div class="guardian-card" style="padding:42px;text-align:center;"><h1>Arquivo muito grande</h1><p class="guardian-muted">O arquivo enviado ultrapassa o limite permitido para análise.</p><a href="/start" class="guardian-btn guardian-btn-primary">Tentar novamente</a></div></div></section>""",
            ),
            413,
        )

    @app.errorhandler(500)
    def internal_error(error):
        if request.path.startswith("/api"):
            return (
                jsonify(
                    {
                        "ok": False,
                        "error": "internal_error",
                        "message": "Erro interno no servidor.",
                    }
                ),
                500,
            )
        return (
            render_public_page(
                title="Erro interno — Guardian AI",
                description="Ocorreu um erro interno.",
                active="",
                html="""<section class="guardian-section"><div class="guardian-container"><div class="guardian-card" style="padding:42px;text-align:center;"><h1>Erro interno</h1><p class="guardian-muted">Ocorreu um erro inesperado ao processar sua solicitação.</p><a href="/" class="guardian-btn guardian-btn-primary">Voltar para o início</a></div></div></section>""",
            ),
            500,
        )

    return app


app = create_app()


if __name__ == "__main__":
    host = os.getenv("FLASK_HOST", "127.0.0.1")
    port = int(os.getenv("FLASK_PORT", "5000"))
    debug = os.getenv("FLASK_DEBUG", "0") == "1"
    if socketio is not None:
        socketio.run(
            app, host=host, port=port, debug=debug, allow_unsafe_werkzeug=debug
        )
    else:
        app.run(host=host, port=port, debug=debug)
