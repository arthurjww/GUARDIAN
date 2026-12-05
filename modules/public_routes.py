import os
import json
from datetime import datetime
from html import escape
from pathlib import Path
from flask import Blueprint, Response, send_file, abort, redirect

try:
    from campaign_engine import list_public_campaigns, get_public_campaign
    from realtime_events import recent_events
except Exception:  # pragma: no cover
    list_public_campaigns = get_public_campaign = recent_events = None


public_bp = Blueprint("public", __name__)


MODULE_ROOT = Path("/home/guardian/GUARDIAN/modules").resolve()
PACKAGE_ROOT = MODULE_ROOT.parent if (MODULE_ROOT.parent / "Templates").exists() else MODULE_ROOT
PROJECT_ROOT = Path("/home/guardian/GUARDIAN").resolve()

_template_candidates = [
    PROJECT_ROOT / "Templates" / "public" / "base.html",
    PROJECT_ROOT / "templates" / "public" / "base.html",
    MODULE_ROOT / "templates" / "public" / "base.html",
]
BASE_TEMPLATE_PATH = Path("/home/guardian/GUARDIAN/templates/public/base.html")

ICON_CSS = """
.guardian-feature-icon,
.guardian-panel-icon,
.guardian-step-icon,
.guardian-report-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    color: var(--guardian-blue);
    background:
        radial-gradient(circle at 28% 20%, rgba(14, 165, 233, 0.20), transparent 44%),
        linear-gradient(135deg, #ffffff, var(--guardian-blue-soft));
    border: 1px solid var(--border);
    box-shadow: 0 14px 30px rgba(7, 87, 216, 0.12);
}

.guardian-feature-icon {
    width: 58px;
    height: 58px;
    border-radius: 18px;
    margin-bottom: 18px;
}

.guardian-panel-icon {
    width: 74px;
    height: 74px;
    border-radius: 25px;
    flex: 0 0 auto;
}

.guardian-step-icon {
    width: 54px;
    height: 54px;
    border-radius: 18px;
    flex: 0 0 auto;
}

.guardian-report-icon {
    width: 76px;
    height: 76px;
    border-radius: 26px;
    margin: 0 auto 20px;
}

.guardian-svg-icon {
    display: block;
    width: 1em;
    height: 1em;
}

.guardian-feature-icon .guardian-svg-icon {
    width: 31px;
    height: 31px;
}

.guardian-panel-icon .guardian-svg-icon {
    width: 40px;
    height: 40px;
}

.guardian-step-icon .guardian-svg-icon {
    width: 30px;
    height: 30px;
}

.guardian-report-icon .guardian-svg-icon {
    width: 42px;
    height: 42px;
}

.guardian-tab-button {
    display: inline-flex;
    align-items: center;
    gap: 8px;
}

.guardian-tab-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 20px;
    height: 20px;
}

.guardian-tab-icon .guardian-svg-icon {
    width: 18px;
    height: 18px;
}

.guardian-icon-primary {
    color: var(--guardian-blue);
}

.guardian-icon-muted {
    color: var(--text-light);
}

.guardian-icon-soft {
    color: var(--guardian-cyan);
}

.guardian-panel-head {
    display: flex;
    align-items: center;
    gap: 18px;
    margin-bottom: 24px;
}

.guardian-panel-head h2 {
    margin: 0 0 4px;
    font-size: 24px;
    letter-spacing: -0.035em;
}

.guardian-panel-head p {
    margin: 0;
}

.guardian-email-box {
    display: flex;
    align-items: center;
    gap: 18px;
}

.guardian-scan-line {
    animation: guardianIconScan 2.1s ease-in-out infinite;
}

.guardian-link-spark,
.guardian-icon-pulse {
    animation: guardianIconPulse 2.4s ease-in-out infinite;
    transform-origin: center;
}

.guardian-file-corner {
    color: var(--guardian-cyan);
}

@keyframes guardianIconScan {
    0%, 100% {
        transform: translateY(-5px);
        opacity: 0.35;
    }

    50% {
        transform: translateY(5px);
        opacity: 1;
    }
}

@keyframes guardianIconPulse {
    0%, 100% {
        opacity: 0.35;
        transform: scale(0.92);
    }

    50% {
        opacity: 1;
        transform: scale(1.08);
    }
}

@media (max-width: 640px) {
    .guardian-panel-head,
    .guardian-email-box {
        align-items: flex-start;
    }

    .guardian-panel-icon {
        width: 58px;
        height: 58px;
        border-radius: 20px;
    }

    .guardian-panel-icon .guardian-svg-icon {
        width: 31px;
        height: 31px;
    }
}
"""


PAGE_EXTRA_CSS = """
.guardian-content-shell {
    display: grid;
    gap: 24px;
}

.guardian-page-card {
    padding: clamp(26px, 4vw, 46px);
}

.guardian-page-card h2,
.guardian-page-card h3 {
    letter-spacing: -0.035em;
}

.guardian-page-card h2 {
    margin: 0 0 14px;
    font-size: clamp(28px, 4vw, 42px);
}

.guardian-page-card h3 {
    margin: 18px 0 10px;
    font-size: 22px;
}

.guardian-page-card p,
.guardian-page-card li {
    color: var(--text-muted);
    font-size: 16px;
    line-height: 1.8;
}

.guardian-page-card ul,
.guardian-page-card ol {
    margin: 14px 0 0;
    padding-left: 20px;
}

.guardian-mini-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 18px;
}

.guardian-mini-card {
    padding: 22px;
    border: 1px solid var(--border);
    border-radius: 22px;
    background: rgba(255, 255, 255, 0.72);
    box-shadow: 0 14px 34px rgba(15, 23, 42, 0.06);
    transition: transform var(--transition), border-color var(--transition), box-shadow var(--transition);
}

.guardian-mini-card:hover {
    transform: translateY(-4px);
    border-color: var(--border-strong);
    box-shadow: 0 20px 46px rgba(15, 23, 42, 0.10);
}

.guardian-mini-card h3 {
    margin: 14px 0 8px;
    font-size: 20px;
}

.guardian-timeline {
    display: grid;
    gap: 14px;
    margin-top: 24px;
}

.guardian-timeline-item {
    display: grid;
    grid-template-columns: 92px 1fr;
    gap: 18px;
    padding: 18px;
    border: 1px solid var(--border);
    border-radius: 22px;
    background: rgba(248, 251, 255, 0.8);
}

.guardian-timeline-year {
    color: var(--guardian-blue);
    font-weight: 900;
}

.guardian-contact-card {
    display: flex;
    gap: 18px;
    align-items: flex-start;
    padding: 22px;
    border: 1px solid var(--border);
    border-radius: 24px;
    background: rgba(255, 255, 255, 0.78);
    transition: transform var(--transition), box-shadow var(--transition), border-color var(--transition);
}

.guardian-contact-card:hover {
    transform: translateY(-4px);
    border-color: var(--border-strong);
    box-shadow: 0 20px 46px rgba(7, 87, 216, 0.10);
}

.guardian-contact-card h3 {
    margin: 0 0 8px;
}

.guardian-contact-card p {
    margin: 0 0 14px;
}

.guardian-link-inline {
    color: var(--guardian-blue);
    font-weight: 850;
    text-decoration: none;
}

.guardian-link-inline:hover {
    text-decoration: underline;
}

.guardian-note-box {
    padding: 20px;
    border-radius: 22px;
    border: 1px solid var(--border-strong);
    background: linear-gradient(135deg, rgba(234, 242, 255, 0.88), rgba(255, 255, 255, 0.92));
}

.guardian-warning-box {
    padding: 20px;
    border-radius: 22px;
    border: 1px solid #fde68a;
    background: #fffbeb;
}

@media (max-width: 980px) {
    .guardian-mini-grid {
        grid-template-columns: 1fr;
    }

    .guardian-timeline-item {
        grid-template-columns: 1fr;
    }
}
"""


PROTECTION_PAGES_CSS = """
.guardian-product-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 22px;
}

.guardian-product-card {
    position: relative;
    overflow: hidden;
    padding: clamp(26px, 4vw, 38px);
    border: 1px solid var(--border);
    border-radius: 28px;
    background:
        radial-gradient(circle at 92% 4%, rgba(14,165,233,.11), transparent 34%),
        linear-gradient(180deg, rgba(255,255,255,.96), rgba(248,251,255,.92));
    box-shadow: var(--shadow-soft);
    transition: transform var(--transition), border-color var(--transition), box-shadow var(--transition);
}

.guardian-product-card:hover {
    transform: translateY(-5px);
    border-color: var(--border-strong);
    box-shadow: var(--shadow-medium);
}

.guardian-product-card h2,
.guardian-product-card h3 {
    letter-spacing: -0.04em;
}

.guardian-product-card h2 {
    margin: 18px 0 10px;
    font-size: clamp(28px, 4vw, 40px);
}

.guardian-product-card h3 {
    margin: 14px 0 8px;
    font-size: 20px;
}

.guardian-product-card p,
.guardian-product-card li {
    color: var(--text-muted);
    line-height: 1.75;
}

.guardian-product-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-top: 24px;
}

.guardian-product-badge-row {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 18px;
}

.guardian-product-badge {
    display: inline-flex;
    align-items: center;
    min-height: 30px;
    padding: 0 11px;
    border-radius: 999px;
    border: 1px solid var(--border);
    background: rgba(234,242,255,.72);
    color: var(--guardian-blue);
    font-size: 12px;
    font-weight: 850;
}

.guardian-how-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 16px;
    margin-top: 26px;
}

.guardian-how-step {
    position: relative;
    padding: 22px;
    border: 1px solid var(--border);
    border-radius: 22px;
    background: rgba(255,255,255,.84);
}

.guardian-how-step-number {
    width: 34px;
    height: 34px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border-radius: 12px;
    background: var(--guardian-blue-soft);
    color: var(--guardian-blue);
    font-weight: 900;
    margin-bottom: 14px;
}

.guardian-feature-list {
    display: grid;
    gap: 12px;
    margin-top: 18px;
}

.guardian-feature-line {
    display: flex;
    align-items: flex-start;
    gap: 12px;
    padding: 14px 0;
    border-bottom: 1px solid var(--border);
}

.guardian-feature-line:last-child {
    border-bottom: 0;
}

.guardian-feature-check {
    width: 28px;
    height: 28px;
    flex: 0 0 auto;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border-radius: 10px;
    background: #dcfce7;
    color: #15803d;
    font-weight: 900;
}

.guardian-architecture {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    align-items: center;
    gap: 12px;
    margin-top: 26px;
}

.guardian-architecture-node {
    padding: 20px;
    text-align: center;
    border: 1px solid var(--border);
    border-radius: 20px;
    background: #fff;
    font-weight: 850;
}

.guardian-architecture-arrow {
    display: none;
}

.guardian-product-note {
    margin-top: 24px;
    padding: 20px;
    border-radius: 20px;
    border: 1px solid var(--border-strong);
    background: linear-gradient(135deg, rgba(234,242,255,.82), rgba(255,255,255,.96));
}

@media (max-width: 980px) {
    .guardian-product-grid,
    .guardian-how-grid,
    .guardian-architecture {
        grid-template-columns: 1fr 1fr;
    }
}

@media (max-width: 640px) {
    .guardian-product-grid,
    .guardian-how-grid,
    .guardian-architecture {
        grid-template-columns: 1fr;
    }
}
"""


def merge_css(*parts):
    return "\n".join(part for part in parts if part)


def guardian_icon(name, title="Ícone Guardian"):
    safe_title = escape(title)

    icons = {
        "link": """
            <g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                <path class="guardian-icon-muted" d="M10.2 13.8a4.2 4.2 0 0 1 0-5.9l2.2-2.2a4.2 4.2 0 0 1 5.9 5.9l-1.1 1.1"></path>
                <path class="guardian-icon-primary" d="M13.8 10.2a4.2 4.2 0 0 1 0 5.9l-2.2 2.2a4.2 4.2 0 0 1-5.9-5.9l1.1-1.1"></path>
                <path class="guardian-icon-soft" d="M9.5 14.5l5-5"></path>
                <circle class="guardian-link-spark guardian-icon-soft" cx="18.4" cy="5.6" r="1.2" fill="currentColor" stroke="none"></circle>
            </g>
        """,
        "file_scan": """
            <g fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
                <path class="guardian-icon-primary" d="M7 3.5h7.2L18 7.4v13.1H7z"></path>
                <path class="guardian-file-corner" d="M14.2 3.5v4h3.8"></path>
                <path class="guardian-icon-muted" d="M9.4 12.5h5.2M9.4 16h4.2"></path>
                <path class="guardian-icon-soft guardian-scan-line" d="M5.5 10.2h15"></path>
                <path class="guardian-icon-soft" d="M5 6.5V5.1c0-.9.7-1.6 1.6-1.6H8"></path>
                <path class="guardian-icon-soft" d="M19 17.5v1.4c0 .9-.7 1.6-1.6 1.6H16"></path>
            </g>
        """,
        "email": """
            <g fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
                <rect class="guardian-icon-primary" x="3.5" y="5.5" width="17" height="13" rx="2.2"></rect>
                <path class="guardian-icon-soft" d="M4.5 7.4 12 13l7.5-5.6"></path>
                <path class="guardian-icon-muted" d="M7.2 16.2h9.6"></path>
            </g>
        """,
        "message": """
            <g fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
                <path class="guardian-icon-primary" d="M5.2 4.8h13.6c1.1 0 2 .9 2 2v8.4c0 1.1-.9 2-2 2H10l-4.8 3v-3H5.2c-1.1 0-2-.9-2-2V6.8c0-1.1.9-2 2-2Z"></path>
                <path class="guardian-icon-soft" d="M7.6 9h8.8"></path>
                <path class="guardian-icon-muted" d="M7.6 12.5h6.4"></path>
            </g>
        """,
        "report": """
            <g fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
                <path class="guardian-icon-primary" d="M7 3.5h7.2L18 7.4v13.1H7z"></path>
                <path class="guardian-file-corner" d="M14.2 3.5v4h3.8"></path>
                <path class="guardian-icon-soft" d="M9.5 16.2l2-2.4 1.7 1.5 2.3-4"></path>
                <path class="guardian-icon-muted" d="M9.5 10h3"></path>
            </g>
        """,
        "ai": """
            <g fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
                <rect class="guardian-icon-primary" x="7" y="7" width="10" height="10" rx="2.2"></rect>
                <path class="guardian-icon-muted" d="M9.5 3.5v3.5M14.5 3.5v3.5M9.5 17v3.5M14.5 17v3.5M3.5 9.5H7M3.5 14.5H7M17 9.5h3.5M17 14.5h3.5"></path>
                <path class="guardian-icon-soft" d="M10 13.7 11.2 10h1.6l1.2 3.7M10.5 12.6h3"></path>
            </g>
        """,
        "shield": """
            <g fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
                <path class="guardian-icon-primary" d="M12 3.4 19 6v5.3c0 4.5-2.9 8-7 9.3-4.1-1.3-7-4.8-7-9.3V6z"></path>
                <path class="guardian-icon-soft" d="m8.8 12 2.1 2.1 4.5-4.8"></path>
            </g>
        """,
        "scan": """
            <g fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
                <path class="guardian-icon-muted" d="M5 8V5.8c0-.5.3-.8.8-.8H8"></path>
                <path class="guardian-icon-muted" d="M16 5h2.2c.5 0 .8.3.8.8V8"></path>
                <path class="guardian-icon-muted" d="M19 16v2.2c0 .5-.3.8-.8.8H16"></path>
                <path class="guardian-icon-muted" d="M8 19H5.8c-.5 0-.8-.3-.8-.8V16"></path>
                <path class="guardian-icon-primary guardian-scan-line" d="M4.5 12h15"></path>
                <path class="guardian-icon-soft" d="M8.4 9.2h7.2M8.4 14.8h5"></path>
            </g>
        """,
        "fingerprint_file": """
            <g fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round">
                <path class="guardian-icon-primary" d="M6.5 3.5h7.4l3.6 3.7v13.3h-11z"></path>
                <path class="guardian-file-corner" d="M13.9 3.5v3.8h3.6"></path>
                <path class="guardian-icon-soft" d="M10.3 15.6c-.8-1.2-1.2-2.6-.7-3.9.6-1.5 1.9-2.2 3.2-2.2 1.7 0 3.4 1.1 3.7 3.1"></path>
                <path class="guardian-icon-muted" d="M11.7 17.5c-1.7-1.8-3.1-4.8-1.6-7.2 1.2-2 3.4-2.7 5.2-2.1 1.5.5 2.9 1.8 3.4 3.8"></path>
                <path class="guardian-icon-soft guardian-scan-line" d="M4.8 8.6h15.4"></path>
            </g>
        """,
        "mail_forward": """
            <g fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
                <rect class="guardian-icon-primary" x="3.5" y="6" width="12.5" height="10.5" rx="2"></rect>
                <path class="guardian-icon-soft" d="M4.4 7.8 9.8 12l5.4-4.2"></path>
                <path class="guardian-icon-muted" d="M15.7 12h4.4"></path>
                <path class="guardian-icon-muted" d="m18.2 9.7 2.4 2.3-2.4 2.3"></path>
            </g>
        """,
    }

    body = icons.get(name, icons["shield"])

    return f"""
    <svg
        class="guardian-svg-icon"
        xmlns="http://www.w3.org/2000/svg"
        viewBox="0 0 24 24"
        role="img"
        aria-label="{safe_title}"
    >
        <title>{safe_title}</title>
        {body}
    </svg>
    """


def render_public_page(
    *,
    title="Guardian AI — Análise de golpes digitais",
    description="Analise e-mails, links, PDFs, imagens e mensagens suspeitas com inteligência artificial.",
    keywords="guardian ai, phishing, golpes digitais, segurança digital, inteligência artificial",
    active="home",
    html="",
    css="",
    js="",
    lang="pt-BR",
    canonical_url="",
    og_title=None,
    og_description=None,
    og_image="/static/public/img/guardian.png",
    extra_head=""
):
    if not BASE_TEMPLATE_PATH.exists():
        return Response(
            "Erro: templates/public/base.html não encontrado.",
            status=500,
            mimetype="text/plain"
        )

    base = BASE_TEMPLATE_PATH.read_text(encoding="utf-8")

    if not canonical_url:
        canonical_url = os.getenv("PUBLIC_BASE_URL", "http://localhost:5000")

    replacements = {
        "{{PAGE_LANG}}": escape(lang),
        "{{PAGE_TITLE}}": escape(title),
        "{{PAGE_DESCRIPTION}}": escape(description),
        "{{PAGE_KEYWORDS}}": escape(keywords),
        "{{OG_TITLE}}": escape(og_title or title),
        "{{OG_DESCRIPTION}}": escape(og_description or description),
        "{{OG_IMAGE}}": escape(og_image),
        "{{CANONICAL_URL}}": escape(canonical_url),
        "{{EXTRA_HEAD}}": extra_head or "",
        "{{ACTIVE_PAGE}}": escape(active),
        "{{PAGE_HTML}}": html or "",
        "{{PAGE_CSS}}": css or "",
        "{{PAGE_JS}}": js or "",
        "{{CURRENT_YEAR}}": str(datetime.now().year),
    }

    for key, value in replacements.items():
        base = base.replace(key, value)

    return Response(base, mimetype="text/html")


@public_bp.route("/")
@public_bp.route("/home")
def home():
    html = f"""
    <section class="guardian-section guardian-hero-shell">
        <div class="guardian-container">
            <div class="guardian-grid guardian-grid-2" style="align-items: center;">
                <div class="guardian-reveal">
                    <div class="guardian-kicker">
                        <span class="guardian-kicker-dot"></span>
                        Segurança digital com IA
                    </div>

                    <h1 class="guardian-title">
                        Analise golpes antes de cair neles com o
                        <span class="text-gradient">Guardian AI</span>
                    </h1>

                    <p class="guardian-subtitle">
                        Envie links, e-mails, PDFs, imagens ou mensagens suspeitas.
                        O Guardian coleta evidências, calcula o risco e gera um relatório
                        claro para ajudar você a tomar uma decisão segura.
                    </p>

                    <div style="display: flex; gap: 12px; flex-wrap: wrap; margin-top: 32px;">
                        <a href="/start" class="guardian-btn guardian-btn-primary guardian-pulse">
                            Comece aqui
                        </a>
                        <a href="/how-email-works" class="guardian-btn guardian-btn-secondary">
                            Usar por e-mail
                        </a>
                    </div>
                </div>

                <div class="guardian-reveal">
                    <div class="guardian-scan-card guardian-float">
                        <div style="display: flex; justify-content: center; margin-bottom: 24px;">
                            <img
                                src="/static/public/img/guardian.png"
                                alt="Guardian AI"
                                style="width: 210px; height: 210px; object-fit: contain;"
                            >
                        </div>

                        <div class="guardian-card" style="padding: 20px; box-shadow: none;">
                            <div style="display: flex; justify-content: space-between; gap: 18px; align-items: center;">
                                <div>
                                    <strong style="display: block; font-size: 18px;">Análise inteligente</strong>
                                    <span class="guardian-muted">Texto, links, arquivos e e-mails</span>
                                </div>
                                <span class="guardian-status-pill safe">Online</span>
                            </div>

                            <div style="margin-top: 22px; height: 10px; background: var(--guardian-blue-soft); border-radius: 999px; overflow: hidden;">
                                <div style="height: 100%; width: 78%; background: linear-gradient(135deg, var(--guardian-blue), var(--guardian-cyan)); border-radius: inherit;"></div>
                            </div>

                            <p class="guardian-muted" style="margin-bottom: 0;">
                                O Guardian combina análise técnica, IA e evidências para estimar a chance de golpe.
                            </p>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </section>

    <section class="guardian-section-sm">
        <div class="guardian-container">
            <div class="guardian-grid guardian-grid-4">
                <div class="guardian-card guardian-reveal" style="padding: 24px;">
                    <div class="guardian-feature-icon">
                        {guardian_icon("link", "Links suspeitos")}
                    </div>
                    <h3>Links suspeitos</h3>
                    <p class="guardian-muted">Analise domínios, HTTPS, redirects, reputação e sinais de phishing.</p>
                </div>

                <div class="guardian-card guardian-reveal" style="padding: 24px;">
                    <div class="guardian-feature-icon">
                        {guardian_icon("email", "E-mails suspeitos")}
                    </div>
                    <h3>E-mails</h3>
                    <p class="guardian-muted">Verifique remetente, assunto, corpo, links e anexos suspeitos.</p>
                </div>

                <div class="guardian-card guardian-reveal" style="padding: 24px;">
                    <div class="guardian-feature-icon">
                        {guardian_icon("file_scan", "Arquivos sendo escaneados")}
                    </div>
                    <h3>Arquivos</h3>
                    <p class="guardian-muted">Envie PDFs, arquivos .eml ou textos para análise de risco.</p>
                </div>

                <div class="guardian-card guardian-reveal" style="padding: 24px;">
                    <div class="guardian-feature-icon">
                        {guardian_icon("report", "Relatório Guardian")}
                    </div>
                    <h3>Relatório claro</h3>
                    <p class="guardian-muted">Receba uma nota, um nível de risco e explicações simples.</p>
                </div>
            </div>
        </div>
    </section>

    <section class="guardian-section">
        <div class="guardian-container">
            <div class="guardian-reveal" style="max-width: 850px; margin-bottom: 30px;">
                <div class="guardian-kicker">
                    <span class="guardian-kicker-dot"></span>
                    Proteção contínua
                </div>
                <h2 style="font-size: clamp(34px, 5vw, 56px); letter-spacing: -.055em; margin: 18px 0 10px;">
                    O Guardian também pode acompanhar você <span class="text-gradient" style="background:linear-gradient(135deg,var(--guardian-blue),var(--guardian-cyan));-webkit-background-clip:text;background-clip:text;color:transparent;">durante o uso</span>
                </h2>
                <p class="guardian-subtitle">
                    Além das análises manuais, o ecossistema Guardian possui ferramentas para analisar
                    conteúdo diretamente no navegador e proteger sua caixa de entrada.
                </p>
            </div>

            <div class="guardian-product-grid">
                <article class="guardian-product-card guardian-reveal">
                    <div class="guardian-feature-icon">{guardian_icon("scan", "Guardian Browser")}</div>
                    <span class="guardian-status-pill safe">Guardian Browser</span>
                    <h2>Analise elementos sem sair da página</h2>
                    <p>
                        Ative o Guardian Inspect, selecione uma área da página e deixe o Guardian analisar
                        textos, links, imagens, formulários e a estrutura daquele elemento.
                    </p>
                    <div class="guardian-product-actions">
                        <a href="/protection/browser" class="guardian-btn guardian-btn-primary">Conhecer a extensão</a>
                    </div>
                </article>

                <article class="guardian-product-card guardian-reveal">
                    <div class="guardian-feature-icon">{guardian_icon("email", "Guardian Mail")}</div>
                    <span class="guardian-status-pill safe">Guardian Mail</span>
                    <h2>Uma caixa de e-mail com análise integrada</h2>
                    <p>
                        Conecte sua conta de e-mail ao Guardian para analisar mensagens, links, anexos,
                        autenticação do remetente e possíveis campanhas antes de confiar no conteúdo.
                    </p>
                    <div class="guardian-product-actions">
                        <a href="/protection/email" class="guardian-btn guardian-btn-primary">Conhecer o Guardian Mail</a>
                    </div>
                </article>
            </div>

            <div style="text-align:center;margin-top:24px;" class="guardian-reveal">
                <a href="/protection" class="guardian-btn guardian-btn-secondary">Ver todas as formas de proteção</a>
            </div>
        </div>
    </section>
    """

    return render_public_page(
        title="Guardian AI — Análise de golpes digitais",
        description="Analise e-mails, links, PDFs, imagens e mensagens suspeitas com inteligência artificial.",
        active="home",
        html=html,
        css=merge_css(ICON_CSS, PROTECTION_PAGES_CSS)
    )


@public_bp.route("/protection")
@public_bp.route("/protecao")
def protection_hub():
    html = f"""
    <section class="guardian-section guardian-hero-shell">
        <div class="guardian-container">
            <div class="guardian-reveal" style="max-width: 920px; margin-bottom: 34px;">
                <div class="guardian-kicker"><span class="guardian-kicker-dot"></span> Ecossistema Guardian</div>
                <h1 class="guardian-title">Proteção que acompanha você <span class="text-gradient">além do scanner</span></h1>
                <p class="guardian-subtitle">
                    O Guardian pode ser usado de forma pontual no site, mas também pode estar presente
                    onde golpes normalmente chegam: no navegador e na caixa de e-mail.
                </p>
            </div>

            <div class="guardian-product-grid">
                <article class="guardian-product-card guardian-reveal">
                    <div class="guardian-panel-icon">{guardian_icon("scan", "Guardian Browser")}</div>
                    <div class="guardian-product-badge-row">
                        <span class="guardian-product-badge">Extensão de navegador</span>
                        <span class="guardian-product-badge">Guardian Inspect</span>
                    </div>
                    <h2>Guardian Browser</h2>
                    <p>
                        Selecione elementos suspeitos dentro de uma página. O Guardian transforma o componente
                        em dados analisáveis e verifica texto, URLs, redirects, imagens, formulários e contexto.
                    </p>
                    <div class="guardian-product-actions">
                        <a href="/protection/browser" class="guardian-btn guardian-btn-primary">Como funciona</a>
                    </div>
                </article>

                <article class="guardian-product-card guardian-reveal">
                    <div class="guardian-panel-icon">{guardian_icon("email", "Guardian Mail")}</div>
                    <div class="guardian-product-badge-row">
                        <span class="guardian-product-badge">E-mail protegido</span>
                        <span class="guardian-product-badge">Análise automática</span>
                    </div>
                    <h2>Guardian Mail</h2>
                    <p>
                        Uma interface de e-mail conectada ao motor do Guardian. Mensagens são analisadas e
                        organizadas em caixa de entrada, suspeitos e quarentena, com explicações de risco.
                    </p>
                    <div class="guardian-product-actions">
                        <a href="/protection/email" class="guardian-btn guardian-btn-primary">Como funciona</a>
                        <a href="https://board.fraudguardian.com.br" class="guardian-btn guardian-btn-secondary" target="_blank" rel="noopener noreferrer">Abrir Guardian Mail</a>
                    </div>
                </article>
            </div>

            <div class="guardian-card guardian-reveal" style="padding:30px;margin-top:24px;">
                <div class="guardian-panel-head">
                    <div class="guardian-panel-icon">{guardian_icon("ai", "Motor Guardian")}</div>
                    <div>
                        <h2>Um motor, várias interfaces</h2>
                        <p class="guardian-muted">Browser, Mail e site público usam os mesmos princípios de análise e explicação de risco.</p>
                    </div>
                </div>
                <div class="guardian-architecture">
                    <div class="guardian-architecture-node">Guardian Browser</div>
                    <div class="guardian-architecture-node">Guardian Engine</div>
                    <div class="guardian-architecture-node">Guardian Mail</div>
                </div>
            </div>
        </div>
    </section>
    """
    return render_public_page(
        title="Proteção Guardian — Browser e E-mail",
        description="Conheça o Guardian Browser e o Guardian Mail, duas formas de levar a análise do Guardian para o navegador e para a caixa de entrada.",
        active="",
        html=html,
        css=merge_css(ICON_CSS, PROTECTION_PAGES_CSS)
    )


@public_bp.route("/protection/browser")
@public_bp.route("/guardian-browser")
def guardian_browser_page():
    html = f"""
    <section class="guardian-section guardian-hero-shell">
        <div class="guardian-container">
            <div class="guardian-grid guardian-grid-2" style="align-items:center;">
                <div class="guardian-reveal">
                    <div class="guardian-kicker"><span class="guardian-kicker-dot"></span> Guardian Browser</div>
                    <h1 class="guardian-title">Analise o que parece suspeito <span class="text-gradient">direto na página</span></h1>
                    <p class="guardian-subtitle">
                        O Guardian Browser adiciona um modo de inspeção ao navegador. Você escolhe exatamente
                        o conteúdo que quer verificar e o Guardian analisa o elemento e tudo que existe dentro dele.
                    </p>
                    <div class="guardian-product-badge-row">
                        <span class="guardian-product-badge">Texto</span>
                        <span class="guardian-product-badge">Links</span>
                        <span class="guardian-product-badge">Imagens</span>
                        <span class="guardian-product-badge">Formulários</span>
                        <span class="guardian-product-badge">DOM</span>
                    </div>
                </div>

                <div class="guardian-scan-card guardian-reveal">
                    <div class="guardian-panel-head">
                        <div class="guardian-panel-icon">{guardian_icon("scan", "Guardian Inspect")}</div>
                        <div><h2>Guardian Inspect</h2><p class="guardian-muted">Selecione. Contextualize. Analise.</p></div>
                    </div>
                    <div class="guardian-feature-list">
                        <div class="guardian-feature-line"><span class="guardian-feature-check">✓</span><div><strong>Seleção visual</strong><div class="guardian-muted">O elemento é destacado antes da análise.</div></div></div>
                        <div class="guardian-feature-line"><span class="guardian-feature-check">✓</span><div><strong>Análise profunda</strong><div class="guardian-muted">Elementos internos também são coletados de forma controlada.</div></div></div>
                        <div class="guardian-feature-line"><span class="guardian-feature-check">✓</span><div><strong>Privacidade por padrão</strong><div class="guardian-muted">Valores digitados em campos não são enviados.</div></div></div>
                    </div>
                </div>
            </div>
        </div>
    </section>

    <section class="guardian-section-sm">
        <div class="guardian-container">
            <div class="guardian-card guardian-page-card guardian-reveal">
                <div class="guardian-kicker"><span class="guardian-kicker-dot"></span> Como funciona</div>
                <h2 style="margin-top:18px;">Da seleção ao Guardian Score</h2>
                <div class="guardian-how-grid">
                    <div class="guardian-how-step"><span class="guardian-how-step-number">1</span><h3>Ative o Inspect</h3><p>Clique na extensão e escolha iniciar a análise de um elemento.</p></div>
                    <div class="guardian-how-step"><span class="guardian-how-step-number">2</span><h3>Selecione a área</h3><p>A borda mostra o container escolhido. É possível subir ou descer na hierarquia.</p></div>
                    <div class="guardian-how-step"><span class="guardian-how-step-number">3</span><h3>Extração segura</h3><p>Texto, links, imagens, formulários e estrutura são convertidos em contexto analisável.</p></div>
                    <div class="guardian-how-step"><span class="guardian-how-step-number">4</span><h3>Resultado</h3><p>O Guardian devolve score, classificação e evidências sem tirar você da página.</p></div>
                </div>
            </div>
        </div>
    </section>

    <section class="guardian-section-sm">
        <div class="guardian-container guardian-content-shell">
            <div class="guardian-card guardian-page-card guardian-reveal">
                <div class="guardian-panel-head">
                    <div class="guardian-panel-icon">{guardian_icon("link", "Análise de links")}</div>
                    <div><h2>O que pode ser analisado</h2><p class="guardian-muted">O elemento não precisa ser apenas um link ou um texto.</p></div>
                </div>
                <div class="guardian-mini-grid">
                    <article class="guardian-mini-card"><h3>Texto</h3><p>Procura urgência, pressão, pedidos suspeitos e outros sinais de engenharia social.</p></article>
                    <article class="guardian-mini-card"><h3>Links</h3><p>Analisa domínio, redirects, typosquatting, destino e outros sinais de phishing.</p></article>
                    <article class="guardian-mini-card"><h3>Formulários</h3><p>Identifica campos sensíveis e verifica para onde o formulário envia os dados, sem coletar o conteúdo digitado.</p></article>
                </div>
                <div class="guardian-product-note">
                    <strong>Exemplo:</strong> ao selecionar um card de login, o Guardian pode relacionar o texto da página,
                    o domínio, uma imagem de marca, um campo de senha e um formulário que envia dados para outro domínio.
                </div>
            </div>
        </div>
    </section>

    <section class="guardian-section-sm">
        <div class="guardian-container">
            <div class="guardian-card guardian-reveal" style="padding:30px;text-align:center;">
                <h2 style="margin-top:0;">Guardian Browser faz parte do ecossistema de proteção</h2>
                <p class="guardian-muted">Conheça também a proteção de e-mail integrada ao Guardian.</p>
                <div class="guardian-product-actions" style="justify-content:center;">
                    <a href="/protection/email" class="guardian-btn guardian-btn-secondary">Conhecer Guardian Mail</a>
                    <a href="/protection" class="guardian-btn guardian-btn-primary">Voltar para Proteção</a>
                </div>
            </div>
        </div>
    </section>
    """
    return render_public_page(
        title="Guardian Browser — Análise direto no navegador",
        description="Conheça o Guardian Browser e o Guardian Inspect, que analisam elementos, links, textos e formulários diretamente na página.",
        active="",
        html=html,
        css=merge_css(ICON_CSS, PAGE_EXTRA_CSS, PROTECTION_PAGES_CSS)
    )


@public_bp.route("/protection/email")
@public_bp.route("/guardian-mail")
def guardian_mail_page():
    html = f"""
    <section class="guardian-section guardian-hero-shell">
        <div class="guardian-container">
            <div class="guardian-grid guardian-grid-2" style="align-items:center;">
                <div class="guardian-reveal">
                    <div class="guardian-kicker"><span class="guardian-kicker-dot"></span> Guardian Mail</div>
                    <h1 class="guardian-title">Sua caixa de entrada com uma <span class="text-gradient">camada de proteção</span></h1>
                    <p class="guardian-subtitle">
                        O Guardian Mail conecta sua conta ao motor do Guardian e transforma a caixa de e-mail
                        em uma interface de análise contínua, com classificação de risco e explicações técnicas.
                    </p>
                    <div class="guardian-product-actions">
                        <a href="https://board.fraudguardian.com.br" target="_blank" rel="noopener noreferrer" class="guardian-btn guardian-btn-primary guardian-pulse">Abrir Guardian Mail</a>
                        <a href="/how-email-works" class="guardian-btn guardian-btn-secondary">Usar por encaminhamento</a>
                    </div>
                </div>

                <div class="guardian-scan-card guardian-reveal">
                    <div class="guardian-panel-head">
                        <div class="guardian-panel-icon">{guardian_icon("email", "E-mail protegido")}</div>
                        <div><h2>Análise antes da confiança</h2><p class="guardian-muted">Cada mensagem ganha contexto de segurança.</p></div>
                    </div>
                    <div class="guardian-feature-list">
                        <div class="guardian-feature-line"><span class="guardian-feature-check">✓</span><div><strong>Remetente</strong><div class="guardian-muted">SPF, DKIM, DMARC e divergências de identidade.</div></div></div>
                        <div class="guardian-feature-line"><span class="guardian-feature-check">✓</span><div><strong>Links</strong><div class="guardian-muted">URLs, redirects, domínios e possíveis sinais de impersonação.</div></div></div>
                        <div class="guardian-feature-line"><span class="guardian-feature-check">✓</span><div><strong>Anexos</strong><div class="guardian-muted">Arquivos entram na análise e downloads podem ser bloqueados em quarentena.</div></div></div>
                    </div>
                </div>
            </div>
        </div>
    </section>

    <section class="guardian-section-sm">
        <div class="guardian-container">
            <div class="guardian-card guardian-page-card guardian-reveal">
                <div class="guardian-kicker"><span class="guardian-kicker-dot"></span> Como funciona</div>
                <h2 style="margin-top:18px;">Da sua conta até a classificação</h2>
                <div class="guardian-how-grid">
                    <div class="guardian-how-step"><span class="guardian-how-step-number">1</span><h3>Conecte a conta</h3><p>Informe seu provedor e os servidores IMAP/SMTP. O Guardian testa a conexão antes de salvar.</p></div>
                    <div class="guardian-how-step"><span class="guardian-how-step-number">2</span><h3>Sincronização</h3><p>As mensagens são importadas para análise sem depender da interface original do provedor.</p></div>
                    <div class="guardian-how-step"><span class="guardian-how-step-number">3</span><h3>Análise Guardian</h3><p>Conteúdo, autenticação do remetente, links, redirects, anexos e evidências são combinados.</p></div>
                    <div class="guardian-how-step"><span class="guardian-how-step-number">4</span><h3>Organização</h3><p>O resultado é apresentado como Caixa de entrada, Suspeitos ou Quarentena, com relatório detalhado.</p></div>
                </div>
            </div>
        </div>
    </section>

    <section class="guardian-section-sm">
        <div class="guardian-container guardian-content-shell">
            <div class="guardian-card guardian-page-card guardian-reveal">
                <div class="guardian-panel-head">
                    <div class="guardian-panel-icon">{guardian_icon("shield", "Proteção de e-mail")}</div>
                    <div><h2>O que muda na prática</h2><p class="guardian-muted">O Guardian adiciona contexto de segurança à experiência de e-mail.</p></div>
                </div>
                <div class="guardian-mini-grid">
                    <article class="guardian-mini-card"><h3>Remetente suspeito</h3><p>Falhas ou ausência de autenticação podem ser sinalizadas ao lado do remetente.</p></article>
                    <article class="guardian-mini-card"><h3>Redirect visível</h3><p>Links com redirecionamentos podem exibir alerta e a cadeia de destinos antes de você confiar neles.</p></article>
                    <article class="guardian-mini-card"><h3>Quarentena</h3><p>Mensagens de alto risco ficam separadas e seus anexos podem ter o download bloqueado.</p></article>
                </div>
                <div class="guardian-product-note">
                    O Guardian Mail não substitui seu provedor de e-mail: ele funciona como uma camada de análise e interface
                    conectada à sua conta, mantendo o motor de segurança do Guardian no centro do processo.
                </div>
            </div>
        </div>
    </section>

    <section class="guardian-section-sm">
        <div class="guardian-container">
            <div class="guardian-card guardian-reveal" style="padding:30px;text-align:center;">
                <h2 style="margin-top:0;">Proteção no e-mail e no navegador</h2>
                <p class="guardian-muted">Use o Guardian Mail para a caixa de entrada e o Guardian Browser durante a navegação.</p>
                <div class="guardian-product-actions" style="justify-content:center;">
                    <a href="/protection/browser" class="guardian-btn guardian-btn-secondary">Conhecer Guardian Browser</a>
                    <a href="https://board.fraudguardian.com.br" target="_blank" rel="noopener noreferrer" class="guardian-btn guardian-btn-primary">Abrir Guardian Mail</a>
                </div>
            </div>
        </div>
    </section>
    """
    return render_public_page(
        title="Guardian Mail — E-mail com proteção integrada",
        description="Conheça o Guardian Mail, a interface de e-mail protegida pelo motor de análise do Guardian AI.",
        active="email",
        html=html,
        css=merge_css(ICON_CSS, PAGE_EXTRA_CSS, PROTECTION_PAGES_CSS)
    )


DOCS_DIR = Path(os.getenv("GUARDIAN_DOCS_DIR", str(PROJECT_ROOT / "docs"))).resolve()

ALLOWED_DOC_EXTENSIONS = {
    ".pdf"
}


def format_file_size(size_bytes):
    try:
        size_bytes = int(size_bytes)
    except Exception:
        return "Tamanho desconhecido"

    if size_bytes < 1024:
        return f"{size_bytes} B"

    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"

    return f"{size_bytes / (1024 * 1024):.1f} MB"


def format_doc_title(filename):
    name = Path(filename).stem
    name = name.replace("_", " ").replace("-", " ")
    return name.title()


def list_public_docs():
    if not DOCS_DIR.exists():
        return []

    docs = []

    for file_path in sorted(DOCS_DIR.iterdir(), key=lambda item: item.name.lower()):
        if not file_path.is_file():
            continue

        if file_path.suffix.lower() not in ALLOWED_DOC_EXTENSIONS:
            continue

        stat = file_path.stat()

        docs.append({
            "filename": file_path.name,
            "title": format_doc_title(file_path.name),
            "size": format_file_size(stat.st_size),
            "updated_at": datetime.fromtimestamp(stat.st_mtime).strftime("%d/%m/%Y"),
            "url": f"/docs/file/{file_path.name}"
        })

    return docs


def build_docs_cards():
    docs = list_public_docs()

    if not docs:
        return """
        <div class="guardian-card guardian-reveal" style="padding: 28px;">
            <div class="guardian-panel-head">
                <div class="guardian-panel-icon">
                    {icon}
                </div>
                <div>
                    <h2>Nenhum documento encontrado</h2>
                    <p class="guardian-muted">
                        Adicione arquivos PDF na pasta <strong>docs/</strong> para que eles apareçam aqui automaticamente.
                    </p>
                </div>
            </div>
        </div>
        """.format(icon=guardian_icon("file_scan", "Documentos"))

    cards = []

    for doc in docs:
        title = escape(doc["title"])
        filename = escape(doc["filename"])
        size = escape(doc["size"])
        updated_at = escape(doc["updated_at"])
        url = escape(doc["url"])

        cards.append(f"""
        <a href="{url}" target="_blank" rel="noopener noreferrer" class="guardian-doc-card guardian-reveal">
            <div class="guardian-feature-icon">
                {guardian_icon("file_scan", "Documento PDF")}
            </div>

            <div>
                <span class="guardian-doc-type">PDF</span>
                <h3>{title}</h3>

                <p class="guardian-muted">
                    Arquivo: {filename}
                </p>

                <div class="guardian-doc-meta">
                    <span>{size}</span>
                    <span>Atualizado em {updated_at}</span>
                </div>
            </div>
        </a>
        """)

    return "\n".join(cards)
@public_bp.route("/docs/file/<path:filename>")
def open_doc_file(filename):
    safe_filename = Path(filename).name
    file_path = (DOCS_DIR / safe_filename).resolve()

    if not str(file_path).startswith(str(DOCS_DIR)):
        abort(403)

    if not file_path.exists() or not file_path.is_file():
        abort(404)

    if file_path.suffix.lower() not in ALLOWED_DOC_EXTENSIONS:
        abort(403)

    return send_file(
        file_path,
        mimetype="application/pdf",
        as_attachment=False,
        download_name=file_path.name
    )
@public_bp.route("/start")
def start():
    html = f"""
    <section class="guardian-section">
        <div class="guardian-container">
            <div style="text-align: center; max-width: 850px; margin: 0 auto 38px;" class="guardian-reveal">
                <div class="guardian-kicker">
                    <span class="guardian-kicker-dot"></span>
                    Comece aqui
                </div>

                <h1 class="guardian-title">
                    Envie algo suspeito para análise
                </h1>

                <p class="guardian-subtitle" style="margin-left: auto; margin-right: auto;">
                    Escolha o tipo de conteúdo, envie para o Guardian e receba um relatório
                    com pontuação de risco, evidências encontradas e recomendação final.
                </p>
            </div>

            <div class="guardian-scan-card guardian-reveal" data-guardian-tabs>
                <div class="guardian-tab-list" role="tablist" style="margin-bottom: 28px;">
                    <button class="guardian-tab-button active" data-tab-target="url" aria-selected="true" type="button">
                        <span class="guardian-tab-icon">{guardian_icon("link", "URL")}</span>
                        <span>URL</span>
                    </button>

                    <button class="guardian-tab-button" data-tab-target="file" aria-selected="false" type="button">
                        <span class="guardian-tab-icon">{guardian_icon("file_scan", "Arquivo")}</span>
                        <span>Arquivo</span>
                    </button>

                    <button class="guardian-tab-button" data-tab-target="email" aria-selected="false" type="button">
                        <span class="guardian-tab-icon">{guardian_icon("email", "E-mail")}</span>
                        <span>E-mail</span>
                    </button>

                    <button class="guardian-tab-button" data-tab-target="text" aria-selected="false" type="button">
                        <span class="guardian-tab-icon">{guardian_icon("message", "Texto")}</span>
                        <span>Texto</span>
                    </button>
                </div>

                <div data-tab-panel="url">
                    <div class="guardian-panel-head">
                        <div class="guardian-panel-icon">
                            {guardian_icon("link", "Análise de link")}
                        </div>
                        <div>
                            <h2>Analisar link suspeito</h2>
                            <p class="guardian-muted">
                                Cole uma URL para verificar domínio, HTTPS, redirecionamentos e sinais de phishing.
                            </p>
                        </div>
                    </div>

                    <form id="guardianUrlForm">
                        <label for="urlInput"><strong>Link suspeito</strong></label>
                        <div style="display: flex; gap: 12px; margin-top: 10px; flex-wrap: wrap;">
                            <input
                                id="urlInput"
                                class="guardian-form-control"
                                name="url"
                                placeholder="https://exemplo-suspeito.com"
                                style="flex: 1; min-width: 260px;"
                                required
                            >
                            <button class="guardian-btn guardian-btn-primary" type="submit">
                                Analisar URL
                            </button>
                        </div>
                    </form>
                </div>

                <div data-tab-panel="file" hidden>
                    <div class="guardian-panel-head">
                        <div class="guardian-panel-icon">
                            {guardian_icon("file_scan", "Arquivo sendo escaneado")}
                        </div>
                        <div>
                            <h2>Escanear arquivo</h2>
                            <p class="guardian-muted">
                                Envie um PDF, .eml, imagem ou texto para uma análise inicial de risco.
                            </p>
                        </div>
                    </div>

                    <form id="guardianFileForm" enctype="multipart/form-data">
                        <label for="fileInput"><strong>Arquivo para análise</strong></label>
                        <p class="guardian-muted">
                            Formatos recomendados: .pdf, .eml, .txt, .html, .png, .jpg.
                        </p>
                        <div style="display: flex; gap: 12px; margin-top: 10px; flex-wrap: wrap;">
                            <input
                                id="fileInput"
                                class="guardian-form-control"
                                name="file"
                                type="file"
                                style="flex: 1; min-width: 260px; padding-top: 13px;"
                                required
                            >
                            <button class="guardian-btn guardian-btn-primary" type="submit">
                                Analisar arquivo
                            </button>
                        </div>
                    </form>
                </div>

                <div data-tab-panel="email" hidden>
                    <div class="guardian-panel-head">
                        <div class="guardian-panel-icon">
                            {guardian_icon("email", "Análise de e-mail")}
                        </div>
                        <div>
                            <h2>Analisar e-mail</h2>
                            <p class="guardian-muted">
                                Informe remetente, assunto e corpo do e-mail para o Guardian procurar sinais suspeitos.
                            </p>
                        </div>
                    </div>

                    <form id="guardianEmailForm">
                        <div class="guardian-grid guardian-grid-2">
                            <div>
                                <label for="emailSender"><strong>Remetente</strong></label>
                                <input id="emailSender" class="guardian-form-control" name="sender" placeholder="exemplo@dominio.com">
                            </div>

                            <div>
                                <label for="emailSubject"><strong>Assunto</strong></label>
                                <input id="emailSubject" class="guardian-form-control" name="subject" placeholder="Assunto do e-mail">
                            </div>
                        </div>

                        <div style="margin-top: 16px;">
                            <label for="emailBody"><strong>Corpo do e-mail</strong></label>
                            <textarea id="emailBody" class="guardian-form-control" name="body" placeholder="Cole aqui o conteúdo do e-mail suspeito..." required></textarea>
                        </div>

                        <div style="margin-top: 16px;">
                            <button class="guardian-btn guardian-btn-primary" type="submit">
                                Analisar e-mail
                            </button>
                        </div>
                    </form>
                </div>

                <div data-tab-panel="text" hidden>
                    <div class="guardian-panel-head">
                        <div class="guardian-panel-icon">
                            {guardian_icon("message", "Análise de mensagem")}
                        </div>
                        <div>
                            <h2>Analisar mensagem</h2>
                            <p class="guardian-muted">
                                Cole uma mensagem de WhatsApp, SMS, Instagram ou outro canal.
                            </p>
                        </div>
                    </div>

                    <form id="guardianTextForm">
                        <label for="textInput"><strong>Mensagem suspeita</strong></label>
                        <textarea
                            id="textInput"
                            class="guardian-form-control"
                            name="text"
                            placeholder="Cole aqui uma mensagem de WhatsApp, SMS, Instagram, Telegram ou outro canal..."
                            required
                        ></textarea>

                        <div style="margin-top: 16px;">
                            <button class="guardian-btn guardian-btn-primary" type="submit">
                                Analisar texto
                            </button>
                        </div>
                    </form>
                </div>

                <div id="guardianStartStatus" style="margin-top: 26px;" hidden></div>
            </div>
        </div>
    </section>
    """

    js = """
    (function () {
        const statusBox = document.getElementById("guardianStartStatus");

        function showStatus(type, message) {
            if (!statusBox) return;

            const colors = {
                loading: "warning",
                success: "safe",
                error: "danger"
            };

            statusBox.hidden = false;
            statusBox.innerHTML = `
                <div class="guardian-card" style="padding: 18px; box-shadow: none;">
                    <span class="guardian-status-pill ${colors[type] || "warning"}">${message}</span>
                </div>
            `;
        }

        async function postJSON(url, payload) {
            const response = await fetch(url, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify(payload)
            });

            return await response.json();
        }

        function goToReport(data) {
            if (data && data.ok && data.report_code) {
                window.location.href = "/report/" + encodeURIComponent(data.report_code);
                return;
            }

            showStatus("error", data.message || "Não foi possível gerar o relatório.");
        }

        const urlForm = document.getElementById("guardianUrlForm");
        const textForm = document.getElementById("guardianTextForm");
        const emailForm = document.getElementById("guardianEmailForm");
        const fileForm = document.getElementById("guardianFileForm");

        if (urlForm) {
            urlForm.addEventListener("submit", async function (event) {
                event.preventDefault();

                const url = document.getElementById("urlInput").value.trim();

                if (!url) {
                    showStatus("error", "Informe uma URL para análise.");
                    return;
                }

                showStatus("loading", "Analisando URL...");

                try {
                    const data = await postJSON("/api/analyze/link", { url });
                    goToReport(data);
                } catch (error) {
                    showStatus("error", "Erro ao analisar URL.");
                }
            });
        }

        if (textForm) {
            textForm.addEventListener("submit", async function (event) {
                event.preventDefault();

                const text = document.getElementById("textInput").value.trim();

                if (!text) {
                    showStatus("error", "Informe uma mensagem para análise.");
                    return;
                }

                showStatus("loading", "Analisando texto...");

                try {
                    const data = await postJSON("/api/analyze/text", { text });
                    goToReport(data);
                } catch (error) {
                    showStatus("error", "Erro ao analisar texto.");
                }
            });
        }

        if (emailForm) {
            emailForm.addEventListener("submit", async function (event) {
                event.preventDefault();

                const payload = {
                    sender: document.getElementById("emailSender").value.trim(),
                    subject: document.getElementById("emailSubject").value.trim(),
                    body: document.getElementById("emailBody").value.trim()
                };

                if (!payload.body) {
                    showStatus("error", "Cole o corpo do e-mail para análise.");
                    return;
                }

                showStatus("loading", "Analisando e-mail...");

                try {
                    const data = await postJSON("/api/analyze/email", payload);
                    goToReport(data);
                } catch (error) {
                    showStatus("error", "Erro ao analisar e-mail.");
                }
            });
        }

        if (fileForm) {
            fileForm.addEventListener("submit", async function (event) {
                event.preventDefault();

                const input = document.getElementById("fileInput");

                if (!input.files || !input.files.length) {
                    showStatus("error", "Selecione um arquivo.");
                    return;
                }

                const formData = new FormData();
                formData.append("file", input.files[0]);

                showStatus("loading", "Enviando e analisando arquivo...");

                try {
                    const response = await fetch("/api/analyze/file", {
                        method: "POST",
                        body: formData
                    });

                    const data = await response.json();
                    goToReport(data);
                } catch (error) {
                    showStatus("error", "Erro ao analisar arquivo.");
                }
            });
        }
    })();
    """

    return render_public_page(
        title="Comece aqui — Guardian AI",
        description="Envie links, arquivos, e-mails ou mensagens suspeitas para análise.",
        active="start",
        html=html,
        css=ICON_CSS,
        js=js
    )


@public_bp.route("/r/<code>")
def email_report_alias(code):
    # Relatórios gerados pelo IMAP usam /r/<código>; a página pública é compartilhada.
    return redirect(f"/report/{code}", code=302)


@public_bp.route("/report/<code>")
def report_page(code):
    safe_code = escape(code)
    code_json = json.dumps(code)

    html = f"""
    <section class="guardian-section">
        <div class="guardian-container">
            <div class="guardian-reveal" style="text-align: center; max-width: 850px; margin: 0 auto 34px;">
                <div class="guardian-report-icon">
                    {guardian_icon("report", "Relatório Guardian")}
                </div>

                <div class="guardian-kicker">
                    <span class="guardian-kicker-dot"></span>
                    Relatório Guardian
                </div>

                <h1 class="guardian-title">
                    Análise completa
                </h1>

                <p class="guardian-subtitle" style="margin-left: auto; margin-right: auto;">
                    Código do relatório: <strong>{safe_code}</strong>
                </p>
            </div>

            <div id="reportRoot" class="guardian-scan-card guardian-reveal">
                <p class="guardian-muted">Carregando relatório...</p>
            </div>
        </div>
    </section>
    """

    report_css = """
    .guardian-report-tabs {
        display: flex;
        gap: 8px;
        padding: 6px;
        margin-bottom: 24px;
        border: 1px solid var(--border);
        border-radius: 18px;
        background: rgba(248, 251, 255, 0.86);
        width: fit-content;
        max-width: 100%;
        overflow-x: auto;
    }

    .guardian-report-tab {
        border: 0;
        border-radius: 13px;
        background: transparent;
        color: var(--text-muted);
        padding: 11px 16px;
        font: inherit;
        font-weight: 800;
        cursor: pointer;
        white-space: nowrap;
        transition: background var(--transition), color var(--transition), box-shadow var(--transition);
    }

    .guardian-report-tab:hover {
        color: var(--guardian-blue);
    }

    .guardian-report-tab.active {
        color: var(--guardian-blue);
        background: #ffffff;
        box-shadow: 0 8px 24px rgba(15, 23, 42, 0.08);
    }

    .guardian-report-panel[hidden] {
        display: none !important;
    }

    .guardian-malware-summary {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(135px, 1fr));
        gap: 12px;
        margin-bottom: 22px;
    }

    .guardian-malware-stat {
        border: 1px solid var(--border);
        border-radius: 18px;
        background: #ffffff;
        padding: 16px;
    }

    .guardian-malware-stat strong {
        display: block;
        font-size: 25px;
        margin-bottom: 4px;
    }

    .guardian-malware-stat span {
        color: var(--text-muted);
        font-size: 13px;
        font-weight: 700;
    }

    .guardian-malware-list {
        display: grid;
        gap: 14px;
    }

    .guardian-malware-file {
        border: 1px solid var(--border);
        border-radius: 20px;
        background: rgba(255, 255, 255, 0.84);
        padding: 20px;
    }

    .guardian-malware-file-head {
        display: flex;
        justify-content: space-between;
        align-items: flex-start;
        gap: 16px;
    }

    .guardian-malware-file-name {
        margin: 0 0 5px;
        font-size: 18px;
        word-break: break-word;
    }

    .guardian-malware-hash {
        color: var(--text-light);
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 12px;
        word-break: break-all;
    }

    .guardian-malware-verdict {
        display: inline-flex;
        align-items: center;
        gap: 7px;
        border-radius: 999px;
        padding: 8px 11px;
        font-size: 12px;
        font-weight: 900;
        white-space: nowrap;
    }

    .guardian-malware-verdict.malware_detected {
        color: #b91c1c;
        background: #fee2e2;
        border: 1px solid #fecaca;
    }

    .guardian-malware-verdict.suspicious {
        color: #b45309;
        background: #fef3c7;
        border: 1px solid #fde68a;
    }

    .guardian-malware-verdict.no_detection {
        color: #047857;
        background: #d1fae5;
        border: 1px solid #a7f3d0;
    }

    .guardian-malware-verdict.unknown {
        color: #475569;
        background: #f1f5f9;
        border: 1px solid #e2e8f0;
    }

    .guardian-malware-verdict.pending {
        color: #1d4ed8;
        background: #dbeafe;
        border: 1px solid #bfdbfe;
    }

    .guardian-malware-pending {
        margin-top: 18px;
        padding: 16px;
        border-radius: 16px;
        border: 1px solid #bfdbfe;
        background: linear-gradient(135deg, #eff6ff, #f8fbff);
        color: #1e3a8a;
        font-size: 13px;
        line-height: 1.65;
    }

    .guardian-malware-pending strong {
        display: block;
        margin-bottom: 4px;
    }

    .guardian-malware-metrics {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 10px;
        margin-top: 18px;
    }

    .guardian-malware-metric {
        padding: 12px;
        border-radius: 14px;
        background: rgba(248, 250, 252, 0.88);
        border: 1px solid #eef2f7;
    }

    .guardian-malware-metric strong {
        display: block;
        font-size: 19px;
        margin-bottom: 2px;
    }

    .guardian-malware-metric span {
        color: var(--text-light);
        font-size: 12px;
        font-weight: 700;
    }

    .guardian-engine-block {
        margin-top: 20px;
        padding-top: 18px;
        border-top: 1px solid var(--border);
    }

    .guardian-engine-block h4 {
        margin: 0 0 12px;
        font-size: 15px;
    }

    .guardian-engine-table-wrap {
        overflow-x: auto;
        border: 1px solid var(--border);
        border-radius: 14px;
    }

    .guardian-engine-table {
        width: 100%;
        border-collapse: collapse;
        min-width: 660px;
        font-size: 13px;
    }

    .guardian-engine-table th,
    .guardian-engine-table td {
        padding: 11px 12px;
        border-bottom: 1px solid var(--border);
        text-align: left;
        vertical-align: top;
    }

    .guardian-engine-table th {
        background: rgba(248, 250, 252, 0.95);
        color: var(--text-light);
        font-size: 11px;
        text-transform: uppercase;
        letter-spacing: .04em;
    }

    .guardian-engine-table tbody tr:last-child td {
        border-bottom: 0;
    }

    .guardian-engine-status {
        display: inline-flex;
        padding: 4px 8px;
        border-radius: 999px;
        font-size: 11px;
        font-weight: 800;
        text-transform: capitalize;
    }

    .guardian-engine-status.malicious { background: #fee2e2; color: #b91c1c; }
    .guardian-engine-status.suspicious { background: #fef3c7; color: #b45309; }
    .guardian-engine-status.harmless { background: #d1fae5; color: #047857; }
    .guardian-engine-status.undetected { background: #f1f5f9; color: #475569; }

    .guardian-engine-empty {
        color: var(--text-muted);
        text-align: center !important;
        padding: 18px !important;
    }

    .guardian-undetected-details {
        margin-top: 12px;
        color: var(--text-muted);
        font-size: 12px;
    }

    .guardian-undetected-details summary {
        cursor: pointer;
        color: var(--guardian-blue);
        font-weight: 800;
    }

    .guardian-undetected-details p {
        margin: 8px 0 0;
        line-height: 1.6;
    }

    .guardian-malware-note {
        margin-top: 18px;
        padding: 16px;
        border-radius: 16px;
        border: 1px solid #dbeafe;
        background: #eff6ff;
        color: #1e3a8a;
        font-size: 13px;
        line-height: 1.6;
    }


    .guardian-score-explain { margin-top:16px; }
    .guardian-score-explain button { border:1px solid var(--border-strong); background:#fff; color:var(--guardian-blue); padding:10px 14px; border-radius:999px; font-weight:850; cursor:pointer; }
    .guardian-score-panel { margin-top:14px; border:1px solid var(--border); border-radius:18px; background:#f8fbff; padding:18px; }
    .guardian-score-row { display:grid; grid-template-columns:minmax(0,1fr) auto; gap:14px; padding:10px 0; border-bottom:1px solid var(--border); }
    .guardian-score-row:last-child { border-bottom:0; }
    .guardian-score-delta { font-weight:900; color:#b91c1c; }
    .guardian-score-delta.protective { color:#047857; }
    .guardian-score-categories { display:flex; flex-wrap:wrap; gap:8px; margin-top:14px; }
    .guardian-score-category { background:#fff; border:1px solid var(--border); border-radius:999px; padding:7px 10px; font-size:12px; font-weight:800; }
    @media (max-width: 760px) {
        .guardian-malware-summary,
        .guardian-malware-metrics {
            grid-template-columns: repeat(2, minmax(0, 1fr));
        }

        .guardian-malware-file-head {
            flex-direction: column;
        }
    }
    """

    js = f"""
    (function () {{
        const reportCode = {code_json};
        const root = document.getElementById("reportRoot");
        let activeTab = "overview";

        function escapeHTML(value) {{
            return String(value ?? "")
                .replaceAll("&", "&amp;")
                .replaceAll("<", "&lt;")
                .replaceAll(">", "&gt;")
                .replaceAll('"', "&quot;")
                .replaceAll("'", "&#039;");
        }}

        function riskClass(level) {{
            if (level === "high") return "danger";
            if (level === "medium") return "warning";
            return "safe";
        }}

        function riskLabel(level, analysisType) {{
            if (analysisType === "file") {{
                if (level === "high") return "Alto risco de malware";
                if (level === "medium") return "Arquivo suspeito";
                return "Baixo risco de malware";
            }}
            if (analysisType === "link") {{
                if (level === "high") return "Alto risco de phishing";
                if (level === "medium") return "Risco moderado de phishing";
                return "Baixo risco de phishing";
            }}
            if (level === "high") return "Alta chance de golpe";
            if (level === "medium") return "Chance média de golpe";
            return "Pouca chance de golpe";
        }}

        function malwareIcon(verdict, score) {{
            if (verdict === "high_risk" || Number(score || 0) >= 7.5) return "⚠";
            if (verdict === "suspicious" || verdict === "elevated" || Number(score || 0) >= 2.5) return "!";
            if (verdict === "error") return "?";
            return "✓";
        }}

        function verdictClass(verdict, score) {{
            if (verdict === "high_risk" || Number(score || 0) >= 7.5) return "malware_detected";
            if (["suspicious", "elevated"].includes(verdict) || Number(score || 0) >= 2.5) return "suspicious";
            if (verdict === "error") return "unknown";
            return "no_detection";
        }}

        function renderFinding(finding) {{
            const severity = escapeHTML(finding?.severity || "info");
            return `<div style="padding:10px 12px;border:1px solid var(--border);border-radius:12px;margin-top:8px;">
                <div style="display:flex;justify-content:space-between;gap:12px;align-items:flex-start;">
                    <strong>${{escapeHTML(finding?.label || "Evidência")}}</strong>
                    <span class="guardian-engine-status ${{severity}}">${{severity}}</span>
                </div>
                <div class="guardian-muted" style="font-size:13px;margin-top:5px;">${{escapeHTML(finding?.description || "")}}</div>
                ${{finding?.value ? `<div class="guardian-malware-hash" style="margin-top:5px;">${{escapeHTML(finding.value)}}</div>` : ""}}
            </div>`;
        }}

        function renderScanNode(node, depth = 0) {{
            const hashes = node?.hashes || {{}};
            const findings = Array.isArray(node?.findings) ? node.findings : [];
            const yara = Array.isArray(node?.yara_matches) ? node.yara_matches : [];
            const children = Array.isArray(node?.children) ? node.children : [];
            const score = Number(node?.score || 0);
            const verdict = node?.verdict || "low_risk";
            const known = node?.known_signature;
            return `<div class="guardian-malware-file" style="margin-left:${{Math.min(depth,4) * 18}}px;">
                <div class="guardian-malware-file-head">
                    <div>
                        <h3 class="guardian-malware-file-name">${{escapeHTML(node?.filename || "arquivo")}}</h3>
                        <div class="guardian-malware-hash">Tipo real: ${{escapeHTML(node?.detected_type || "unknown")}} · ${{Number(node?.size_bytes || 0).toLocaleString("pt-BR")}} bytes</div>
                        <div class="guardian-malware-hash">SHA-256: ${{escapeHTML(node?.sha256 || hashes.sha256 || "não disponível")}}</div>
                    </div>
                    <span class="guardian-malware-verdict ${{verdictClass(verdict, score)}}">${{malwareIcon(verdict, score)}} ${{escapeHTML(node?.verdict_label || "Resultado") }} · ${{score.toFixed(1)}}/10</span>
                </div>
                <div class="guardian-malware-metrics">
                    <div class="guardian-malware-metric"><strong>${{findings.length}}</strong><span>Evidências</span></div>
                    <div class="guardian-malware-metric"><strong>${{yara.length}}</strong><span>YARA</span></div>
                    <div class="guardian-malware-metric"><strong>${{children.length}}</strong><span>Arquivos internos</span></div>
                    <div class="guardian-malware-metric"><strong>${{Math.round(Number(node?.confidence || 0) * 100)}}%</strong><span>Confiança</span></div>
                </div>
                ${{known ? `<div class="guardian-malware-note" style="margin-top:12px;"><strong>Assinatura conhecida:</strong> ${{escapeHTML(known.malware_name || known.name || known.signature || "match")}}</div>` : ""}}
                ${{findings.length ? `<details class="guardian-undetected-details" open><summary>Evidências técnicas (${{findings.length}})</summary>${{findings.slice(0,20).map(renderFinding).join("")}}</details>` : ""}}
                ${{yara.length ? `<details class="guardian-undetected-details"><summary>Regras YARA (${{yara.length}})</summary><p>${{yara.slice(0,20).map(item => escapeHTML(item.rule || item.name || "YARA match")).join(", ")}}</p></details>` : ""}}
                ${{Array.isArray(node?.limits_triggered) && node.limits_triggered.length ? `<div class="guardian-malware-note"><strong>Limites de segurança:</strong> ${{node.limits_triggered.map(escapeHTML).join(", ")}}</div>` : ""}}
                ${{Array.isArray(node?.errors) && node.errors.length ? `<div class="guardian-malware-note"><strong>Observações:</strong> ${{node.errors.map(escapeHTML).join(" · ")}}</div>` : ""}}
                ${{children.length ? `<div style="margin-top:14px;"><strong>Conteúdo interno</strong>${{children.map(child => renderScanNode(child, depth + 1)).join("")}}</div>` : ""}}
            </div>`;
        }}

        function renderMalwareAnalysis(malware) {{
            const files = Array.isArray(malware?.files) ? malware.files : [];
            if (!files.length) return "";
            return `<div class="guardian-malware-summary">
                    <div class="guardian-malware-stat"><strong>${{Number(malware.files_total || files.length)}}</strong><span>Uploads</span></div>
                    <div class="guardian-malware-stat"><strong>${{Number(malware.nodes_total || files.length)}}</strong><span>Objetos inspecionados</span></div>
                    <div class="guardian-malware-stat"><strong>${{Number(malware.malicious_files || 0)}}</strong><span>Alto risco</span></div>
                    <div class="guardian-malware-stat"><strong>${{Number(malware.suspicious_files || 0)}}</strong><span>Suspeitos</span></div>
                    <div class="guardian-malware-stat"><strong>${{Number(malware.clean_files || 0)}}</strong><span>Baixo risco</span></div>
                </div>
                <div class="guardian-malware-list">${{files.map(file => renderScanNode(file, 0)).join("")}}</div>
                <div class="guardian-malware-note"><strong>Motor local:</strong> Hash Database + YARA + análise estática + inspeção recursiva de compactados. Ausência de detecção não garante que um arquivo seja seguro.</div>`;
        }}

        function renderScoreExplanation(explanation) {{
            const positive = Array.isArray(explanation?.positive) ? explanation.positive : [];
            const protective = Array.isArray(explanation?.protective) ? explanation.protective : [];
            const categories = explanation?.categories || {{}};
            if (!positive.length && !protective.length) {{
                return `<p class="guardian-muted">A decomposição detalhada deste relatório não está disponível.</p>`;
            }}
            const rows = [...positive, ...protective].map(item => {{
                const delta = Number(item.weighted_delta || 0);
                return `
                    <div class="guardian-score-row">
                        <div>
                            <strong>${{escapeHTML(item.label || "Evidência")}}</strong>
                            <div class="guardian-muted" style="font-size:12px;margin-top:3px;">${{escapeHTML(item.description || "")}}</div>
                        </div>
                        <div class="guardian-score-delta ${{delta < 0 ? "protective" : ""}}">${{delta >= 0 ? "+" : ""}}${{delta.toFixed(2)}}</div>
                    </div>`;
            }}).join("");
            const categoryHtml = Object.entries(categories).map(([name, value]) =>
                `<span class="guardian-score-category">${{escapeHTML(name)}} · ${{Number(value || 0).toFixed(1)}}</span>`
            ).join("");
            return `${{rows}}${{categoryHtml ? `<div class="guardian-score-categories">${{categoryHtml}}</div>` : ""}}`;
        }}

        function setupTabs() {{
            const buttons = Array.from(root.querySelectorAll("[data-report-tab]"));
            const panels = Array.from(root.querySelectorAll("[data-report-panel]"));

            if (!buttons.some(button => button.dataset.reportTab === activeTab)) {{
                activeTab = "overview";
            }}

            buttons.forEach(button => {{
                button.classList.toggle("active", button.dataset.reportTab === activeTab);
                button.addEventListener("click", () => {{
                    activeTab = button.dataset.reportTab || "overview";
                    buttons.forEach(item => item.classList.toggle("active", item.dataset.reportTab === activeTab));
                    panels.forEach(panel => {{
                        panel.hidden = panel.dataset.reportPanel !== activeTab;
                    }});
                }});
            }});

            panels.forEach(panel => {{
                panel.hidden = panel.dataset.reportPanel !== activeTab;
            }});
        }}

        function renderReport(data) {{
            const report = data.report;

            if (!report) {{
                root.innerHTML = `
                    <div class="guardian-card" style="padding: 24px; box-shadow: none;">
                        <h2>Relatório não encontrado</h2>
                        <p class="guardian-muted">Não foi possível encontrar essa análise.</p>
                        <a href="/start" class="guardian-btn guardian-btn-primary">Fazer nova análise</a>
                    </div>
                `;
                return;
            }}

            const score = Number(report.score || 0);
            const percent = Math.max(0, Math.min(100, score * 10));
            const evidence = report.evidence || [];
            const recommendations = report.recommendations || [];
            const malware = report.malware_analysis || {{}};
            const scoreExplanation = report.score_explanation || {{}};
            const hasMalwareTab = Boolean(malware.available && Array.isArray(malware.files) && malware.files.length);

            const tabs = `
                <div class="guardian-report-tabs" role="tablist" aria-label="Seções do relatório">
                    <button class="guardian-report-tab active" type="button" data-report-tab="overview">Overview</button>
                    ${{hasMalwareTab ? '<button class="guardian-report-tab" type="button" data-report-tab="malware">Malware Analysis</button>' : ''}}
                </div>
            `;

            root.innerHTML = `
                ${{tabs}}

                <div class="guardian-report-panel" data-report-panel="overview">
                    <div class="guardian-grid guardian-grid-2" style="align-items: start;">
                        <div>
                            <span class="guardian-status-pill ${{riskClass(report.risk_level)}}">
                                ${{riskLabel(report.risk_level, report.analysis_type)}}
                            </span>

                            <h2 style="font-size: 42px; margin: 18px 0 8px;">
                                Nota ${{score.toFixed(1)}} / 10
                            </h2>

                            <p class="guardian-muted">
                                ${{escapeHTML(report.summary || "Análise finalizada pelo Guardian AI.")}}
                            </p>

                            <div style="margin-top: 24px; height: 14px; background: var(--guardian-blue-soft); border-radius: 999px; overflow: hidden;">
                                <div style="height: 100%; width: ${{percent}}%; background: linear-gradient(135deg, var(--guardian-blue), var(--guardian-cyan)); border-radius: inherit;"></div>
                            </div>

                            <div class="guardian-score-explain">
                                <button type="button" id="scoreExplainButton">Como este score foi calculado?</button>
                                <div id="scoreExplainPanel" class="guardian-score-panel" hidden>
                                    <div style="display:flex;justify-content:space-between;gap:12px;align-items:center;margin-bottom:8px;">
                                        <strong>Composição do score</strong>
                                        <span class="guardian-muted" style="font-size:12px;">risk × confidence</span>
                                    </div>
                                    ${{renderScoreExplanation(scoreExplanation)}}
                                </div>
                            </div>
                        </div>

                        <div class="guardian-card" style="padding: 24px; box-shadow: none;">
                            <h3 style="margin-top: 0;">Informações da análise</h3>
                            <p><strong>Tipo:</strong> ${{escapeHTML(report.analysis_type)}}</p>
                            <p><strong>Entrada:</strong> ${{escapeHTML(report.input_summary)}}</p>
                            <p><strong>Criado em:</strong> ${{escapeHTML(report.created_at)}}</p>
                        </div>
                    </div>

                    <div class="guardian-grid guardian-grid-2" style="margin-top: 28px;">
                        <div class="guardian-card" style="padding: 24px; box-shadow: none;">
                            <h3 style="margin-top: 0;">Evidências encontradas</h3>
                            ${{
                                evidence.length
                                ? `<ul>${{evidence.map(item => {{
                                    const value = typeof item === "object"
                                        ? `${{item.label || "Evidência"}}: ${{item.description || ""}}`
                                        : item;
                                    return `<li>${{escapeHTML(value)}}</li>`;
                                }}).join("")}}</ul>`
                                : `<p class="guardian-muted">Nenhuma evidência crítica foi registrada.</p>`
                            }}
                        </div>

                        <div class="guardian-card" style="padding: 24px; box-shadow: none;">
                            <h3 style="margin-top: 0;">Recomendações</h3>
                            ${{
                                recommendations.length
                                ? `<ul>${{recommendations.map(item => `<li>${{escapeHTML(item)}}</li>`).join("")}}</ul>`
                                : `<p class="guardian-muted">Use cautela antes de fornecer dados pessoais.</p>`
                            }}
                        </div>
                    </div>
                </div>

                ${{hasMalwareTab ? `
                    <div class="guardian-report-panel" data-report-panel="malware" hidden>
                        <div class="guardian-card" style="padding: 24px; box-shadow: none;">
                            <div style="display:flex;justify-content:space-between;gap:18px;align-items:flex-start;flex-wrap:wrap;margin-bottom:20px;">
                                <div>
                                    <div class="guardian-kicker" style="margin-bottom:10px;">
                                        <span class="guardian-kicker-dot"></span>
                                        Guardian Antivirus
                                    </div>
                                    <h2 style="margin:0 0 8px;">Malware Analysis</h2>
                                    <p class="guardian-muted" style="margin:0;">
                                        Análise local por hashes, YARA, estrutura do arquivo e conteúdo de compactados.
                                    </p>
                                </div>
                            </div>
                            ${{renderMalwareAnalysis(malware)}}
                        </div>
                    </div>
                ` : ''}}

                <div style="margin-top: 28px;">
                    <a href="/start" class="guardian-btn guardian-btn-primary">Nova análise</a>
                </div>
            `;

            setupTabs();
            const explainButton = document.getElementById("scoreExplainButton");
            const explainPanel = document.getElementById("scoreExplainPanel");
            if (explainButton && explainPanel) {{
                explainButton.addEventListener("click", () => {{
                    explainPanel.hidden = !explainPanel.hidden;
                    explainButton.textContent = explainPanel.hidden ? "Como este score foi calculado?" : "Ocultar composição do score";
                }});
            }}
        }}

        async function loadReport() {{
            try {{
                const response = await fetch(
                    "/api/reports/" + encodeURIComponent(reportCode),
                    {{ cache: "no-store" }}
                );
                const data = await response.json();
                renderReport(data);
            }} catch (error) {{
                root.innerHTML = `
                    <div class="guardian-card" style="padding: 24px; box-shadow: none;">
                        <h2>Erro ao carregar relatório</h2>
                        <p class="guardian-muted">Tente novamente mais tarde.</p>
                    </div>
                `;
            }}
        }}

        loadReport();
    }})();
    """

    return render_public_page(
        title=f"Relatório {safe_code} — Guardian AI",
        description="Relatório de análise do Guardian AI.",
        active="",
        html=html,
        css=merge_css(ICON_CSS, report_css),
        js=js
    )


@public_bp.route("/how-email-works")
def how_email_works():
    html = f"""
    <section class="guardian-section">
        <div class="guardian-container">
            <div class="guardian-grid guardian-grid-2" style="align-items: center;">
                <div class="guardian-reveal">
                    <div class="guardian-panel-head">
                        <div class="guardian-panel-icon">
                            {guardian_icon("mail_forward", "Guardian Forward")}
                        </div>
                        <div>
                            <div class="guardian-kicker">
                                <span class="guardian-kicker-dot"></span>
                                Guardian Forward
                            </div>
                        </div>
                    </div>

                    <h1 class="guardian-title">
                        Use o Guardian direto pelo e-mail
                    </h1>

                    <p class="guardian-subtitle">
                        Recebeu um e-mail suspeito? Encaminhe para o Guardian.
                        O sistema analisa o conteúdo, links e anexos, depois retorna
                        um relatório com o nível de risco.
                    </p>

                    <div class="guardian-card guardian-email-box" style="padding: 24px; margin-top: 28px;">
                        <div class="guardian-step-icon">
                            {guardian_icon("email", "Endereço de e-mail")}
                        </div>
                        <div>
                            <strong>Endereço de análise</strong>
                            <p style="font-size: 24px; color: var(--guardian-blue); font-weight: 900; margin: 5px 0 0;">
                                check@fraudguardian.com.br
                            </p>
                        </div>
                    </div>
                </div>

                <div class="guardian-card guardian-reveal" style="padding: 32px;">
                    <h2>Passo a passo</h2>
                    <div style="display: grid; gap: 18px; margin-top: 22px;">
                        <div class="guardian-email-box">
                            <div class="guardian-step-icon">{guardian_icon("email", "Abrir e-mail")}</div>
                            <span class="guardian-muted">Abra o e-mail suspeito.</span>
                        </div>
                        <div class="guardian-email-box">
                            <div class="guardian-step-icon">{guardian_icon("mail_forward", "Encaminhar")}</div>
                            <span class="guardian-muted">Clique em encaminhar e envie para o Guardian.</span>
                        </div>
                        <div class="guardian-email-box">
                            <div class="guardian-step-icon">{guardian_icon("scan", "Análise")}</div>
                            <span class="guardian-muted">Aguarde a análise automática.</span>
                        </div>
                        <div class="guardian-email-box">
                            <div class="guardian-step-icon">{guardian_icon("report", "Relatório")}</div>
                            <span class="guardian-muted">Leia o relatório de risco e as recomendações.</span>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </section>
    """

    return render_public_page(
        title="Como usar por e-mail — Guardian AI",
        description="Aprenda a usar o Guardian encaminhando e-mails suspeitos.",
        active="email",
        html=html,
        css=ICON_CSS
    )


@public_bp.route("/docs")
def docs():
    docs_cards = build_docs_cards()

    html = f"""
    <section class="guardian-section">
        <div class="guardian-container">
            <div class="guardian-reveal" style="max-width: 920px;">
                <div class="guardian-kicker">
                    <span class="guardian-kicker-dot"></span>
                    Documentação
                </div>

                <h1 class="guardian-title">
                    Documentos e materiais do Guardian
                </h1>

                <p class="guardian-subtitle">
                    Acesse os documentos públicos do projeto, incluindo explicações
                    sobre funcionamento, metodologia, arquitetura, sistema de e-mail,
                    análise de links, arquivos e inteligência artificial.
                </p>
            </div>

            <div class="guardian-grid guardian-grid-3" style="margin-top: 42px;">
                <div class="guardian-card guardian-reveal" style="padding: 26px;">
                    <div class="guardian-feature-icon">
                        {guardian_icon("scan", "Coleta")}
                    </div>
                    <h3>Coleta</h3>
                    <p class="guardian-muted">
                        O sistema recebe links, e-mails, PDFs, imagens ou textos enviados pelo usuário.
                    </p>
                </div>

                <div class="guardian-card guardian-reveal" style="padding: 26px;">
                    <div class="guardian-feature-icon">
                        {guardian_icon("ai", "Análise com IA")}
                    </div>
                    <h3>Análise</h3>
                    <p class="guardian-muted">
                        Os módulos verificam domínio, conteúdo, remetente, arquivos, links e sinais suspeitos.
                    </p>
                </div>

                <div class="guardian-card guardian-reveal" style="padding: 26px;">
                    <div class="guardian-feature-icon">
                        {guardian_icon("report", "Relatório")}
                    </div>
                    <h3>Relatório</h3>
                    <p class="guardian-muted">
                        O Guardian transforma evidências em nota de risco, explicação e recomendação.
                    </p>
                </div>
            </div>
        </div>
    </section>

    <section class="guardian-section-sm">
        <div class="guardian-container">
            <div class="guardian-reveal" style="margin-bottom: 26px;">
                <div class="guardian-kicker">
                    <span class="guardian-kicker-dot"></span>
                    Arquivos disponíveis
                </div>

                <h2 style="font-size: clamp(30px, 4vw, 48px); margin: 18px 0 10px; letter-spacing: -0.05em;">
                    Biblioteca de documentos
                </h2>

                <p class="guardian-muted" style="max-width: 760px; font-size: 17px; line-height: 1.8;">
                    Os PDFs abaixo são carregados automaticamente a partir da pasta
                    <strong>docs/</strong>. Para adicionar um novo documento, basta colocar
                    o arquivo nessa pasta e recarregar a página.
                </p>
            </div>

            <div class="guardian-docs-grid">
                {docs_cards}
            </div>
        </div>
    </section>
    """

    css = ICON_CSS + """
    .guardian-docs-grid {
        display: grid;
        grid-template-columns: repeat(3, minmax(0, 1fr));
        gap: 22px;
    }

    .guardian-doc-card {
        display: flex;
        gap: 18px;
        align-items: flex-start;
        padding: 24px;
        min-height: 190px;
        background: rgba(255, 255, 255, 0.86);
        border: 1px solid var(--border);
        border-radius: var(--radius-lg);
        box-shadow: var(--shadow-soft);
        transition:
            transform var(--transition),
            box-shadow var(--transition),
            border-color var(--transition),
            background var(--transition);
    }

    .guardian-doc-card:hover {
        transform: translateY(-5px);
        border-color: var(--guardian-blue);
        background: #ffffff;
        box-shadow: var(--shadow-medium);
    }

    .guardian-doc-card h3 {
        margin: 8px 0 8px;
        font-size: 20px;
        line-height: 1.2;
        letter-spacing: -0.035em;
        color: var(--text);
    }

    .guardian-doc-type {
        display: inline-flex;
        align-items: center;
        min-height: 26px;
        padding: 0 10px;
        border-radius: 999px;
        background: var(--guardian-blue-soft);
        color: var(--guardian-blue);
        border: 1px solid var(--border);
        font-size: 12px;
        font-weight: 900;
        letter-spacing: 0.08em;
    }

    .guardian-doc-meta {
        display: flex;
        flex-wrap: wrap;
        gap: 8px;
        margin-top: 14px;
    }

    .guardian-doc-meta span {
        display: inline-flex;
        align-items: center;
        min-height: 28px;
        padding: 0 10px;
        border-radius: 999px;
        background: var(--bg-soft);
        color: var(--text-muted);
        border: 1px solid var(--border);
        font-size: 12px;
        font-weight: 800;
    }

    @media (max-width: 980px) {
        .guardian-docs-grid {
            grid-template-columns: 1fr;
        }
    }

    @media (max-width: 640px) {
        .guardian-doc-card {
            flex-direction: column;
        }
    }
    """

    return render_public_page(
        title="Documentação — Guardian AI",
        description="Documentação pública do funcionamento do Guardian AI.",
        active="docs",
        html=html,
        css=css
    )

@public_bp.route("/about")
@public_bp.route("/about-us")
def about():
    html = f"""
    <section class="guardian-section guardian-hero-shell">
        <div class="guardian-container">
            <div class="guardian-grid guardian-grid-2" style="align-items: center;">
                <div class="guardian-reveal">
                    <div class="guardian-kicker">
                        <span class="guardian-kicker-dot"></span>
                        Sobre nós
                    </div>

                    <h1 class="guardian-title">
                        O Guardian nasceu de uma ideia anterior: o <span class="text-gradient">FNDetector</span>
                    </h1>

                    <p class="guardian-subtitle">
                        Antes do Guardian AI, houve o FNDetector: um projeto de inteligência artificial
                        voltado à detecção de notícias falsas. Ele serviu como base prática para entender
                        processamento de linguagem natural, classificação de texto e como transformar IA
                        em uma ferramenta com impacto social. A ideia foi desenvolvida e amadurecida por <b>Arthur Witt</b>, <b>Rafael Becker</b> e <b>Yuri Sirtoli<b>.
                    </p>

                    <div style="display: flex; gap: 12px; flex-wrap: wrap; margin-top: 32px;">
                        <a href="/start" class="guardian-btn guardian-btn-primary">Testar o Guardian</a>
                        <a href="https://github.com/arthurjww/FNDetector" class="guardian-btn guardian-btn-primary">Ver github fndetector</a>
                        <a href="/docs" class="guardian-btn guardian-btn-secondary">Ver documentação</a>
                    </div>
                </div>

                <div class="guardian-reveal">
                    <div class="guardian-scan-card guardian-float">
                        <div class="guardian-report-icon">
                            {guardian_icon("ai", "Inteligência artificial")}
                        </div>

                        <div class="guardian-card" style="padding: 22px; box-shadow: none;">
                            <span class="guardian-status-pill safe">Antecessor do Guardian</span>
                            <h2 style="margin: 18px 0 10px; font-size: 30px; letter-spacing: -0.04em;">
                                FNDetector
                            </h2>
                            <p class="guardian-muted" style="margin-bottom: 0;">
                                Um sistema de IA para analisar textos e identificar sinais de notícias falsas.
                                O Guardian leva essa ideia para o contexto de golpes digitais, e-mails,
                                links, arquivos e mensagens suspeitas.
                            </p>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </section>

    <section class="guardian-section-sm">
        <div class="guardian-container guardian-content-shell">
            <div class="guardian-card guardian-page-card guardian-reveal">
                <div class="guardian-panel-head">
                    <div class="guardian-panel-icon">
                        {guardian_icon("shield", "Missão do Guardian")}
                    </div>
                    <div>
                        <div class="guardian-kicker">
                            <span class="guardian-kicker-dot"></span>
                            Nossa missão
                        </div>
                    </div>
                </div>

                <h2>Transformar análise técnica em proteção simples para pessoas reais.</h2>

                <p>
                    O Guardian AI foi pensado para ajudar usuários comuns a entenderem se uma mensagem,
                    link, e-mail, PDF ou imagem pode estar relacionado a golpe. A proposta não é mostrar
                    apenas dados técnicos, mas explicar o risco de forma clara, com evidências, pontuação
                    e recomendações práticas.
                </p>

                <p>
                    A área pública do Guardian é voltada para teste e educação digital. O usuário envia
                    algo suspeito, o sistema coleta sinais relevantes, os analisadores verificam o conteúdo
                    e o relatório final apresenta uma conclusão compreensível.
                </p>
            </div>

            <div class="guardian-mini-grid">
                <article class="guardian-mini-card guardian-reveal">
                    <div class="guardian-feature-icon">{guardian_icon("report", "FNDetector")}</div>
                    <h3>FNDetector</h3>
                    <p>
                        O primeiro passo: usar IA para analisar textos e apoiar a identificação de
                        informações falsas.
                    </p>
                </article>

                <article class="guardian-mini-card guardian-reveal">
                    <div class="guardian-feature-icon">{guardian_icon("scan", "Evolução")}</div>
                    <h3>Evolução</h3>
                    <p>
                        A mesma ideia de classificação e análise textual foi expandida para golpes,
                        phishing, arquivos e links suspeitos.
                    </p>
                </article>

                <article class="guardian-mini-card guardian-reveal">
                    <div class="guardian-feature-icon">{guardian_icon("shield", "Impacto social")}</div>
                    <h3>Impacto social</h3>
                    <p>
                        O objetivo é ajudar pessoas a evitarem perdas, roubo de dados e manipulação
                        digital.
                    </p>
                </article>
            </div>

            <div class="guardian-card guardian-page-card guardian-reveal" id="fndetector">
                <div class="guardian-panel-head">
                    <div class="guardian-panel-icon">
                        {guardian_icon("ai", "FNDetector")}
                    </div>
                    <div>
                        <div class="guardian-kicker">
                            <span class="guardian-kicker-dot"></span>
                            FNDetector
                        </div>
                    </div>
                </div>

                <h2>O antecessor do Guardian</h2>

                <p>
                    O FNDetector foi um projeto de inteligência artificial criado para analisar textos e
                    identificar possíveis notícias falsas. Ele ajudou a consolidar a base técnica que mais
                    tarde seria aplicada no Guardian: coleta de dados, pré-processamento, modelos de IA,
                    avaliação de risco e apresentação de resultados para pessoas não técnicas.
                </p>

                <p>
                    A diferença é que o Guardian amplia o problema. Em vez de focar apenas em notícias
                    falsas, ele analisa golpes digitais: mensagens de WhatsApp, e-mails suspeitos, links,
                    PDFs, imagens e outros conteúdos usados em fraudes online.
                </p>

                <div class="guardian-timeline">
                    <div class="guardian-timeline-item">
                        <div class="guardian-timeline-year" style="color: orange">FNDetector<img src="/static/public/img/fndetector.png" alt="Guardian AI"></div>
                        <div>
                            <strong>IA aplicada à desinformação</strong>
                            <p>
                                Classificação de texto, análise de linguagem e apresentação de resultados
                                para apoiar a identificação de fake news.
                            </p>
                        </div>
                    </div>

                    <div class="guardian-timeline-item">
                        <div class="guardian-timeline-year">Guardian AI<img src="/static/public/img/guardian.png" alt="Guardian AI"></div>
                        <div>
                            <strong>IA aplicada à prevenção de golpes</strong>
                            <p>
                                Análise de e-mails, links, arquivos e mensagens para gerar relatórios de
                                risco explicáveis.
                            </p>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </section>
    """

    return render_public_page(
        title="Sobre nós — Guardian AI",
        description="Conheça a origem do Guardian AI e sua relação com o FNDetector.",
        active="about",
        html=html,
        css=merge_css(ICON_CSS, PAGE_EXTRA_CSS)
    )


@public_bp.route("/contact")
@public_bp.route("/contato")
def contact():
    html = f"""
    <section class="guardian-section guardian-hero-shell">
        <div class="guardian-container">
            <div class="guardian-reveal" style="text-align: center; max-width: 860px; margin: 0 auto 40px;">
                <div class="guardian-kicker">
                    <span class="guardian-kicker-dot"></span>
                    Contato
                </div>

                <h1 class="guardian-title">
                    Fale sobre o <span class="text-gradient">Guardian AI</span>
                </h1>

                <p class="guardian-subtitle" style="margin-left: auto; margin-right: auto;">
                    Use esta página para diferenciar contato de teste, contato sobre pesquisa e contato
                    técnico. Para analisar golpes, prefira a página Comece aqui ou o encaminhamento por e-mail.
                </p>
            </div>

            <div class="guardian-grid guardian-grid-3">
                <article class="guardian-contact-card guardian-reveal">
                    <div class="guardian-step-icon">{guardian_icon("scan", "Testar análise")}</div>
                    <div>
                        <h3>Testar o Guardian</h3>
                        <p class="guardian-muted">
                            Envie um link, texto, e-mail ou arquivo para receber um relatório automático.
                        </p>
                        <a href="/start" class="guardian-link-inline">Comece aqui →</a>
                    </div>
                </article>

                <article class="guardian-contact-card guardian-reveal">
                    <div class="guardian-step-icon">{guardian_icon("mail_forward", "Guardian Forward")}</div>
                    <div>
                        <h3>Análise por e-mail</h3>
                        <p class="guardian-muted">
                            Encaminhe um e-mail suspeito para o endereço de análise do Guardian.
                        </p>
                        <a href="/how-email-works" class="guardian-link-inline">Ver passo a passo →</a>
                    </div>
                </article>

                <article class="guardian-contact-card guardian-reveal">
                    <div class="guardian-step-icon">{guardian_icon("email", "Contato do projeto")}</div>
                    <div>
                        <h3>Contato do projeto</h3>
                        <p class="guardian-muted">
                            Para dúvidas, pesquisa, demonstrações ou feedback sobre o Guardian.
                        </p>
                        <a href="mailto:arthur.johann.witt@gmail.com" class="guardian-link-inline">
                            arthur.johann.witt@gmail.com
                        </a>
                    </div>
                </article>
            </div>
        </div>
    </section>

    <section class="guardian-section-sm">
        <div class="guardian-container guardian-content-shell">
            <div class="guardian-card guardian-page-card guardian-reveal">
                <div class="guardian-panel-head">
                    <div class="guardian-panel-icon">{guardian_icon("report", "Canais")}</div>
                    <div>
                        <div class="guardian-kicker">
                            <span class="guardian-kicker-dot"></span>
                            Canais úteis
                        </div>
                    </div>
                </div>

                <h2>Escolha o canal certo para cada necessidade.</h2>

                <div class="guardian-mini-grid" style="margin-top: 24px;">
                    <article class="guardian-mini-card">
                        <div class="guardian-feature-icon">{guardian_icon("link", "GitHub")}</div>
                        <h3>GitHub</h3>
                        <p>Projetos, código e desenvolvimento.</p>
                        <a href="https://github.com/arthurjww" target="_blank" rel="noopener noreferrer" class="guardian-link-inline">Acessar →</a>
                    </article>

                    <article class="guardian-mini-card">
                        <div class="guardian-feature-icon">{guardian_icon("report", "LinkedIn")}</div>
                        <h3>LinkedIn</h3>
                        <p>Perfil profissional, notícias e publicações.</p>
                        <a href="https://www.linkedin.com/in/arthur-witt-a4a8b531b/" target="_blank" rel="noopener noreferrer" class="guardian-link-inline">Acessar →</a>
                    </article>

                    <article class="guardian-mini-card">
                        <div class="guardian-feature-icon">{guardian_icon("ai", "Medium")}</div>
                        <h3>Medium</h3>
                        <p>Artigos e textos técnicos.</p>
                        <a href="https://medium.com/@arthurjww" target="_blank" rel="noopener noreferrer" class="guardian-link-inline">Acessar →</a>
                    </article>
                </div>
            </div>

            <div class="guardian-note-box guardian-reveal">
                <strong style="color: var(--guardian-blue);">Observação importante:</strong>
                <p class="guardian-muted" style="margin-bottom: 0;">
                    Não envie senhas, códigos de autenticação, dados bancários, documentos pessoais completos
                    ou informações sensíveis por formulário, e-mail ou mensagem. Para testar o Guardian,
                    use exemplos reais apenas quando isso não expuser dados privados.
                </p>
            </div>
        </div>
    </section>
    """

    return render_public_page(
        title="Contato — Guardian AI",
        description="Entre em contato sobre o Guardian AI, pesquisa, demonstrações e feedback.",
        active="contact",
        html=html,
        css=merge_css(ICON_CSS, PAGE_EXTRA_CSS)
    )


@public_bp.route("/limitations")
@public_bp.route("/limites")
def limitations():
    html = f"""
    <section class="guardian-section guardian-hero-shell">
        <div class="guardian-container">
            <div class="guardian-reveal" style="text-align: center; max-width: 880px; margin: 0 auto 40px;">
                <div class="guardian-kicker">
                    <span class="guardian-kicker-dot"></span>
                    Limitações
                </div>

                <h1 class="guardian-title">
                    O Guardian ajuda na decisão, mas <span class="text-gradient">não substitui cautela</span>
                </h1>

                <p class="guardian-subtitle" style="margin-left: auto; margin-right: auto;">
                    Nenhum sistema de IA consegue garantir 100% de certeza. O Guardian apresenta sinais,
                    evidências e uma pontuação de risco, mas golpes podem mudar rapidamente e exigir
                    interpretação humana.
                </p>
            </div>

            <div class="guardian-mini-grid">
                <article class="guardian-mini-card guardian-reveal">
                    <div class="guardian-feature-icon">{guardian_icon("report", "Falsos positivos")}</div>
                    <h3>Falsos positivos</h3>
                    <p>Um conteúdo legítimo pode ser classificado como suspeito se tiver sinais parecidos com golpes.</p>
                </article>

                <article class="guardian-mini-card guardian-reveal">
                    <div class="guardian-feature-icon">{guardian_icon("shield", "Falsos negativos")}</div>
                    <h3>Falsos negativos</h3>
                    <p>Um golpe novo ou muito bem construído pode receber risco menor do que deveria.</p>
                </article>

                <article class="guardian-mini-card guardian-reveal">
                    <div class="guardian-feature-icon">{guardian_icon("scan", "Dados variáveis")}</div>
                    <h3>Contexto muda</h3>
                    <p>Domínios, páginas, redirecionamentos e arquivos podem mudar depois da análise.</p>
                </article>
            </div>
        </div>
    </section>

    <section class="guardian-section-sm">
        <div class="guardian-container guardian-content-shell">
            <div class="guardian-card guardian-page-card guardian-reveal">
                <div class="guardian-panel-head">
                    <div class="guardian-panel-icon">{guardian_icon("shield", "Uso responsável")}</div>
                    <div>
                        <div class="guardian-kicker">
                            <span class="guardian-kicker-dot"></span>
                            Uso responsável
                        </div>
                    </div>
                </div>

                <h2>O que o Guardian faz e o que ele não faz.</h2>

                <div class="guardian-grid guardian-grid-2" style="margin-top: 24px;">
                    <div class="guardian-note-box">
                        <h3>O Guardian pode ajudar a:</h3>
                        <ul>
                            <li>Identificar sinais de phishing, urgência, engenharia social e domínios suspeitos.</li>
                            <li>Organizar evidências técnicas e textuais em um relatório compreensível.</li>
                            <li>Dar uma estimativa de risco para links, e-mails, textos e arquivos.</li>
                            <li>Educar usuários sobre comportamentos comuns em golpes digitais.</li>
                        </ul>
                    </div>

                    <div class="guardian-warning-box">
                        <h3>O Guardian não deve ser usado para:</h3>
                        <ul>
                            <li>Garantir que um arquivo, site ou mensagem é totalmente seguro.</li>
                            <li>Substituir antivírus, análise forense, suporte bancário ou orientação profissional.</li>
                            <li>Tomar decisões financeiras, jurídicas ou de segurança crítica sozinho.</li>
                            <li>Validar documentos oficiais sem conferência em canais institucionais.</li>
                        </ul>
                    </div>
                </div>
            </div>

            <div class="guardian-card guardian-page-card guardian-reveal">
                <h2>Principais limitações técnicas</h2>

                <ul>
                    <li><strong>Modelos de IA podem errar:</strong> a linguagem de golpes muda com frequência.</li>
                    <li><strong>Análises dependem dos dados enviados:</strong> se o usuário envia só parte da mensagem, o resultado pode ficar incompleto.</li>
                    <li><strong>Links podem ser dinâmicos:</strong> uma URL pode entregar conteúdos diferentes por horário, região ou dispositivo.</li>
                    <li><strong>Arquivos exigem camadas extras:</strong> PDFs e imagens podem precisar de OCR, sandbox, reputação externa ou análise antivírus.</li>
                    <li><strong>Relatórios são estimativas:</strong> a nota de risco resume evidências, não uma prova absoluta.</li>
                </ul>
            </div>

            <div class="guardian-note-box guardian-reveal">
                <strong style="color: var(--guardian-blue);">Regra prática:</strong>
                <p class="guardian-muted" style="margin-bottom: 0;">
                    Se o conteúdo pede senha, código de verificação, pagamento, dados bancários ou acesso urgente,
                    confirme sempre em um canal oficial antes de agir, mesmo que o Guardian indique baixo risco.
                </p>
            </div>
        </div>
    </section>
    """

    return render_public_page(
        title="Limitações — Guardian AI",
        description="Entenda as limitações do Guardian AI e como interpretar os relatórios de risco.",
        active="limitations",
        html=html,
        css=merge_css(ICON_CSS, PAGE_EXTRA_CSS)
    )


@public_bp.route("/privacy")
@public_bp.route("/privacidade")
def privacy():
    html = f"""
    <section class="guardian-section guardian-hero-shell">
        <div class="guardian-container">
            <div class="guardian-reveal" style="text-align: center; max-width: 880px; margin: 0 auto 40px;">
                <div class="guardian-kicker">
                    <span class="guardian-kicker-dot"></span>
                    Privacidade
                </div>

                <h1 class="guardian-title">
                    Privacidade precisa fazer parte da <span class="text-gradient">análise de segurança</span>
                </h1>

                <p class="guardian-subtitle" style="margin-left: auto; margin-right: auto;">
                    O Guardian deve processar apenas o necessário para gerar o relatório. A versão pública
                    deve evitar armazenar dados sensíveis e deve tratar arquivos, textos e e-mails com cuidado.
                </p>
            </div>

            <div class="guardian-grid guardian-grid-3">
                <article class="guardian-contact-card guardian-reveal">
                    <div class="guardian-step-icon">{guardian_icon("scan", "Coleta mínima")}</div>
                    <div>
                        <h3>Coleta mínima</h3>
                        <p class="guardian-muted">
                            Guardar somente o necessário para gerar o relatório e melhorar o sistema.
                        </p>
                    </div>
                </article>

                <article class="guardian-contact-card guardian-reveal">
                    <div class="guardian-step-icon">{guardian_icon("shield", "Cuidado com dados")}</div>
                    <div>
                        <h3>Dados sensíveis</h3>
                        <p class="guardian-muted">
                            Evitar senhas, documentos, códigos de autenticação e dados bancários.
                        </p>
                    </div>
                </article>

                <article class="guardian-contact-card guardian-reveal">
                    <div class="guardian-step-icon">{guardian_icon("report", "Relatório")}</div>
                    <div>
                        <h3>Relatórios</h3>
                        <p class="guardian-muted">
                            Exibir uma análise explicativa sem expor desnecessariamente o conteúdo enviado.
                        </p>
                    </div>
                </article>
            </div>
        </div>
    </section>

    <section class="guardian-section-sm">
        <div class="guardian-container guardian-content-shell">
            <div class="guardian-card guardian-page-card guardian-reveal">
                <div class="guardian-panel-head">
                    <div class="guardian-panel-icon">{guardian_icon("shield", "Política de privacidade")}</div>
                    <div>
                        <div class="guardian-kicker">
                            <span class="guardian-kicker-dot"></span>
                            Política de privacidade
                        </div>
                    </div>
                </div>

                <h2>Como os dados devem ser tratados no Guardian.</h2>

                <p>
                    Esta página descreve uma política recomendada para a versão pública do Guardian AI.
                    Como o projeto pode receber e-mails, textos, arquivos e links, a regra principal deve ser:
                    coletar o mínimo possível, armazenar com cuidado e explicar ao usuário o que acontece com
                    o conteúdo enviado.
                </p>

                <div class="guardian-grid guardian-grid-2" style="margin-top: 24px;">
                    <div class="guardian-note-box">
                        <h3>Dados que podem ser processados</h3>
                        <ul>
                            <li>Texto enviado pelo usuário.</li>
                            <li>URL, domínio, redirects e metadados técnicos.</li>
                            <li>Arquivo enviado, nome do arquivo, extensão, tamanho e hash.</li>
                            <li>Resumo do e-mail, remetente informado, assunto e links extraídos.</li>
                            <li>Resultado da análise, nota de risco, evidências e recomendações.</li>
                        </ul>
                    </div>

                    <div class="guardian-warning-box">
                        <h3>Dados que o usuário não deve enviar</h3>
                        <ul>
                            <li>Senhas ou códigos de autenticação.</li>
                            <li>Dados bancários completos.</li>
                            <li>Documentos pessoais completos.</li>
                            <li>Informações médicas, íntimas ou altamente sensíveis.</li>
                            <li>Conteúdo de terceiros sem necessidade para a análise.</li>
                        </ul>
                    </div>
                </div>
            </div>

            <div class="guardian-mini-grid">
                <article class="guardian-mini-card guardian-reveal">
                    <div class="guardian-feature-icon">{guardian_icon("file_scan", "Arquivos")}</div>
                    <h3>Arquivos</h3>
                    <p>
                        Para demonstrações, arquivos enviados podem ser removidos periodicamente após a geração
                        do relatório, mantendo apenas metadados e hash quando necessário.
                    </p>
                </article>

                <article class="guardian-mini-card guardian-reveal">
                    <div class="guardian-feature-icon">{guardian_icon("report", "Relatórios")}</div>
                    <h3>Relatórios públicos</h3>
                    <p>
                        Páginas como /report/&lt;código&gt; devem evitar mostrar conteúdo sensível completo e podem
                        usar resumos seguros da entrada analisada.
                    </p>
                </article>

                <article class="guardian-mini-card guardian-reveal">
                    <div class="guardian-feature-icon">{guardian_icon("link", "Serviços externos")}</div>
                    <h3>Serviços externos</h3>
                    <p>
                        Caso APIs como reputação de links ou antivírus sejam usadas, o usuário deve saber que
                        hashes, URLs ou arquivos podem ser enviados para análise externa.
                    </p>
                </article>
            </div>

            <div class="guardian-card guardian-page-card guardian-reveal">
                <h2>Boas práticas recomendadas</h2>

                <ul>
                    <li>Usar HTTPS em produção.</li>
                    <li>Limitar tamanho e tipos de arquivos aceitos.</li>
                    <li>Escapar dados do usuário antes de exibir no relatório.</li>
                    <li>Evitar salvar o corpo completo de e-mails quando um resumo for suficiente.</li>
                    <li>Definir uma política de retenção para uploads e relatórios antigos.</li>
                    <li>Separar área pública da área administrativa.</li>
                    <li>Registrar logs de erro sem expor dados sensíveis.</li>
                </ul>
            </div>

            <div class="guardian-note-box guardian-reveal">
                <strong style="color: var(--guardian-blue);">Versão de demonstração:</strong>
                <p class="guardian-muted" style="margin-bottom: 0;">
                    Para uma mostra ou apresentação, a melhor escolha é deixar claro que o Guardian é uma
                    ferramenta de apoio e educação digital, não um serviço definitivo de segurança ou perícia.
                </p>
            </div>
        </div>
    </section>
    """

    return render_public_page(
        title="Privacidade — Guardian AI",
        description="Política de privacidade e boas práticas de tratamento de dados no Guardian AI.",
        active="privacy",
        html=html,
        css=merge_css(ICON_CSS, PAGE_EXTRA_CSS)
    )




@public_bp.route("/campaigns")
def campaigns_page():
    campaigns = list_public_campaigns(limit=60) if list_public_campaigns is not None else []
    rows = ""
    for item in campaigns:
        code = escape(str(item.get("public_code") or ""))
        rows += f"""
        <a href="/campaigns/{code}" class="guardian-campaign-row guardian-reveal">
            <div>
                <strong>{escape(str(item.get('name') or 'Campanha detectada'))}</strong>
                <span>{escape(str(item.get('target_brand') or 'Alvo não identificado'))}</span>
            </div>
            <div><strong>{int(item.get('emails_total') or 0)}</strong><span>casos</span></div>
            <div><strong>{float(item.get('risk_score') or 0):.1f}/10</strong><span>risco médio</span></div>
            <div><strong>Ativa</strong><span>{escape(str(item.get('last_seen_at') or '-'))}</span></div>
            <div class="guardian-campaign-arrow">→</div>
        </a>
        """
    if not rows:
        rows = '<div class="guardian-card guardian-reveal" style="padding:32px;text-align:center;"><h3>Nenhuma campanha ativa neste momento</h3><p class="guardian-muted">Uma campanha aparece publicamente quando o Guardian correlaciona pelo menos cinco e-mails únicos com alta similaridade.</p></div>'
    html = f"""
    <section class="guardian-section guardian-hero-shell">
      <div class="guardian-container">
        <div class="guardian-reveal" style="max-width:850px;margin-bottom:34px;">
          <div class="guardian-kicker"><span class="guardian-kicker-dot"></span> Threat Intelligence</div>
          <h1 class="guardian-title">Campanhas <span class="text-gradient">em andamento</span></h1>
          <p class="guardian-subtitle">Sinais agregados de campanhas de fraude detectadas automaticamente pelo Guardian. Dados pessoais e conteúdo das vítimas não são expostos.</p>
        </div>
        <div class="guardian-campaign-table">{rows}</div>
      </div>
    </section>
    """
    css = """
    .guardian-campaign-table{display:grid;gap:10px}.guardian-campaign-row{display:grid;grid-template-columns:minmax(0,2fr) .55fr .7fr .9fr 32px;gap:16px;align-items:center;padding:18px 20px;border:1px solid var(--border);border-radius:20px;background:rgba(255,255,255,.84);box-shadow:var(--shadow-soft);transition:transform var(--transition),border-color var(--transition)}.guardian-campaign-row:hover{transform:translateY(-3px);border-color:var(--guardian-blue)}.guardian-campaign-row>div{display:flex;flex-direction:column;gap:4px}.guardian-campaign-row span{font-size:12px;color:var(--text-muted)}.guardian-campaign-arrow{font-size:22px;color:var(--guardian-blue)}@media(max-width:800px){.guardian-campaign-row{grid-template-columns:1fr 1fr}.guardian-campaign-arrow{display:none}}
    """
    return render_public_page(title="Campanhas em andamento — Guardian AI", description="Campanhas de fraude correlacionadas pelo Guardian AI.", active="campaigns", html=html, css=css)


@public_bp.route("/campaigns/<code>")
def campaign_detail_page(code):
    item = get_public_campaign(code) if get_public_campaign is not None else None
    if not item:
        abort(404)
    domains = item.get("top_domains") or []
    domain_html = "".join(f'<span class="guardian-kicker" style="margin:5px;">{escape(str(domain))} · {int(count)}</span>' for domain, count in domains) or '<span class="guardian-muted">Nenhum domínio agregado disponível.</span>'
    html = f"""
    <section class="guardian-section"><div class="guardian-container">
      <div class="guardian-card guardian-reveal" style="padding:clamp(28px,5vw,54px);">
        <div class="guardian-kicker"><span class="guardian-kicker-dot"></span> Campanha ativa</div>
        <h1 style="font-size:clamp(34px,5vw,58px);letter-spacing:-.055em;margin:18px 0 8px;">{escape(str(item.get('name') or 'Campanha'))}</h1>
        <p class="guardian-subtitle">{escape(str(item.get('summary') or 'Campanha correlacionada automaticamente pelo Guardian.'))}</p>
        <div class="guardian-grid guardian-grid-4" style="margin-top:30px;">
          <div class="guardian-card" style="padding:20px;box-shadow:none;"><strong style="font-size:28px;">{int(item.get('emails_total') or 0)}</strong><p class="guardian-muted">E-mails correlacionados</p></div>
          <div class="guardian-card" style="padding:20px;box-shadow:none;"><strong style="font-size:28px;">{float(item.get('risk_score') or 0):.1f}/10</strong><p class="guardian-muted">Risco médio</p></div>
          <div class="guardian-card" style="padding:20px;box-shadow:none;"><strong>{escape(str(item.get('target_brand') or 'Não definido'))}</strong><p class="guardian-muted">Marca provável</p></div>
          <div class="guardian-card" style="padding:20px;box-shadow:none;"><strong>{escape(str(item.get('last_seen_at') or '-'))}</strong><p class="guardian-muted">Última atividade</p></div>
        </div>
        <h2 style="margin-top:34px;">Indicadores recorrentes</h2><div>{domain_html}</div>
        <div class="guardian-note-box" style="margin-top:30px;">Esta página apresenta somente informações agregadas. Endereços de vítimas, corpos de e-mail e headers completos não são publicados.</div>
      </div>
    </div></section>
    """
    return render_public_page(title=f"{escape(str(item.get('name') or 'Campanha'))} — Guardian AI", description="Detalhes agregados de campanha detectada pelo Guardian.", active="campaigns", html=html, css=PAGE_EXTRA_CSS)


@public_bp.route("/live")
def live_page():
    html = """
    <section class="guardian-section guardian-hero-shell"><div class="guardian-container">
      <div class="guardian-reveal" style="max-width:850px;margin-bottom:30px;">
        <div class="guardian-kicker"><span class="guardian-kicker-dot"></span> Live Threat Monitor</div>
        <h1 class="guardian-title">Guardian <span class="text-gradient">ao vivo</span></h1>
        <p class="guardian-subtitle">Acompanhe eventos de segurança anonimizados enquanto o Guardian processa análises e identifica campanhas.</p>
      </div>
      <div class="guardian-live-shell guardian-reveal">
        <div class="guardian-live-head"><div><span class="guardian-live-dot"></span><strong> LIVE</strong></div><span id="liveConnection">Conectando…</span></div>
        <div id="liveEvents" class="guardian-live-events"></div>
      </div>
    </div></section>
    """
    css = """
    .guardian-live-shell{background:#07111f;color:#dce9fb;border:1px solid #17345e;border-radius:28px;overflow:hidden;box-shadow:0 30px 80px rgba(2,10,24,.25)}.guardian-live-head{display:flex;justify-content:space-between;padding:16px 20px;border-bottom:1px solid #17345e;background:#0b1a30;font-size:12px;color:#8ba6c9}.guardian-live-dot{display:inline-block;width:8px;height:8px;background:#22c55e;border-radius:50%;box-shadow:0 0 0 6px rgba(34,197,94,.12)}.guardian-live-events{min-height:410px;max-height:580px;overflow:auto;padding:14px 20px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}.guardian-live-event{display:grid;grid-template-columns:92px 1fr;gap:14px;padding:11px 0;border-bottom:1px solid rgba(139,166,201,.12)}.guardian-live-time{color:#6384ad}.guardian-live-message{color:#e5f0ff}.guardian-live-type{color:#65a7ff;margin-right:8px}
    """
    js = """
    (function(){const root=document.getElementById('liveEvents');const status=document.getElementById('liveConnection');function add(type,payload){const div=document.createElement('div');div.className='guardian-live-event';const d=new Date(payload?.created_at||Date.now());div.innerHTML=`<span class="guardian-live-time">${d.toLocaleTimeString('pt-BR')}</span><span class="guardian-live-message"><span class="guardian-live-type">${String(type).replaceAll('_',' ')}</span>${payload?.message||'Evento do Guardian'}</span>`;root.appendChild(div);while(root.children.length>80)root.removeChild(root.firstChild);root.scrollTop=root.scrollHeight;}fetch('/api/events/recent?limit=30').then(r=>r.json()).then(data=>(data.events||[]).forEach(e=>add(e.event_type,e.payload))).catch(()=>{});if(window.io){const socket=io('/live',{transports:['websocket','polling']});socket.on('connect',()=>status.textContent='Conectado');socket.on('disconnect',()=>status.textContent='Reconectando…');['email_received','analysis_finished','report_generated','campaign_match','campaign_created'].forEach(name=>socket.on(name,p=>add(name,p)));}else{status.textContent='Modo histórico';}})();
    """
    return render_public_page(title="Live Threat Monitor — Guardian AI", description="Eventos anonimizados do Guardian em tempo real.", active="live", html=html, css=css, js=js, extra_head='<script src="https://cdn.socket.io/4.8.1/socket.io.min.js"></script>')


@public_bp.route("/static/public/img/guardian.png")
def image_gd():
    logo_path = Path(
        os.getenv(
            "GUARDIAN_LOGO_PATH",
            str(PROJECT_ROOT / "static" / "public" / "img" / "guardian.png"),
        )
    )
    if not logo_path.exists():
        abort(404)
    return send_file(str(logo_path), mimetype="image/png")

@public_bp.route("/static/public/img/fndetector.png")
def image_fn():
    logo_path = Path(
        os.getenv(
            "GUARDIAN_FNDETECTOR_LOGO_PATH",
            str(PROJECT_ROOT / "static" / "public" / "img" / "fndetector.png"),
        )
    )
    if not logo_path.exists():
        abort(404)
    return send_file(str(logo_path), mimetype="image/png")
