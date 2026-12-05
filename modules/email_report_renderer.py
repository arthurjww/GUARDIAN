"""
GUARDIAN AI - Email Report Renderer
===================================

Renderiza relatórios do Guardian em HTML e texto puro para resposta por e-mail.

Este módulo foi feito para receber o `report` retornado por:

    from guardian_analyzer import analyze_email_by_id
    report = analyze_email_by_id(email_id)

E então gerar:
- HTML compatível com clientes de e-mail;
- fallback em texto puro;
- opcionalmente, um EmailMessage pronto para envio via SMTP.

Características:
- Sem dependência obrigatória de Jinja2;
- Usa placeholders simples no formato {{ nome_do_campo }};
- Escapa conteúdo dinâmico para evitar HTML quebrado ou inseguro;
- Possui templates padrão embutidos;
- Pode escrever templates editáveis em templates/emails/.
"""

from __future__ import annotations

import argparse
import html
import json
import mimetypes
import os
import re
from datetime import datetime
from email.message import EmailMessage
from email.utils import make_msgid
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple


# ==========================================================
# CONFIGURAÇÕES
# ==========================================================

MODULE_ROOT = Path(__file__).resolve().parent
_PARENT_ROOT = MODULE_ROOT.parent
PROJECT_ROOT = _PARENT_ROOT if any((
    (_PARENT_ROOT / "Templates").exists(),
    (_PARENT_ROOT / "templates").exists(),
    (_PARENT_ROOT / ".env").exists(),
    (_PARENT_ROOT / "guardian.db").exists(),
)) else MODULE_ROOT
_default_email_templates = (PROJECT_ROOT / "Templates" / "emails") if (PROJECT_ROOT / "Templates").exists() else (PROJECT_ROOT / "templates" / "emails")
DEFAULT_TEMPLATE_DIR = os.getenv(
    "GUARDIAN_EMAIL_TEMPLATE_DIR",
    str(_default_email_templates),
)
DEFAULT_HTML_TEMPLATE_NAME = "guardian_report.html"
DEFAULT_TEXT_TEMPLATE_NAME = "guardian_report.txt"
APP_NAME = os.getenv("GUARDIAN_APP_NAME", "Guardian AI")
DEFAULT_PUBLIC_BASE_URL = os.getenv("GUARDIAN_PUBLIC_BASE_URL", "https://guardian.ai")
SUPPORT_EMAIL = os.getenv("GUARDIAN_SUPPORT_EMAIL", "")
EMAIL_LOGO_PATH = os.getenv(
    "GUARDIAN_EMAIL_LOGO_PATH",
    str(PROJECT_ROOT / "static" / "public" / "img" / "guardian.png"),
)
EMAIL_LOGO_URL = os.getenv("GUARDIAN_EMAIL_LOGO_URL", "").strip()

# Email HTML precisa ser conservador. Evite JS, Bootstrap, CSS externo e estilos complexos.
CLASSIFICATION_STYLES = {
    "high_risk": {
        "color": "#ef4444",
        "background": "#fef2f2",
        "border": "#fecaca",
        "label": "Grande chance de golpe",
        "emoji": "⚠️",
    },
    "medium_risk": {
        "color": "#f59e0b",
        "background": "#fffbeb",
        "border": "#fde68a",
        "label": "Chance média de golpe",
        "emoji": "🔎",
    },
    "low_risk": {
        "color": "#10b981",
        "background": "#ecfdf5",
        "border": "#a7f3d0",
        "label": "Pouca chance de golpe",
        "emoji": "✅",
    },
    "unknown": {
        "color": "#64748b",
        "background": "#f8fafc",
        "border": "#e2e8f0",
        "label": "Resultado inconclusivo",
        "emoji": "ℹ️",
    },
}

SEVERITY_STYLES = {
    "high": {"color": "#b91c1c", "background": "#fee2e2", "label": "Alto"},
    "medium": {"color": "#b45309", "background": "#fef3c7", "label": "Médio"},
    "low": {"color": "#0369a1", "background": "#e0f2fe", "label": "Baixo"},
    "positive": {"color": "#047857", "background": "#d1fae5", "label": "Proteção"},
    "info": {"color": "#475569", "background": "#f1f5f9", "label": "Info"},
}

TYPE_LABELS = {
    "sender": "Remetente",
    "text": "Texto",
    "link": "Link",
    "pdf": "PDF",
    "image": "Imagem",
    "reputation": "Reputação",
    "model": "Modelo",
}


# ==========================================================
# TEMPLATES PADRÃO
# ==========================================================

DEFAULT_HTML_TEMPLATE = """<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{{ title }}</title>
</head>
<body style="margin:0;padding:0;background:#f1f5f9;font-family:Arial,Helvetica,sans-serif;color:#0f172a;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background:#f1f5f9;margin:0;padding:24px 0;">
    <tr>
      <td align="center" style="padding:0 12px;">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="max-width:720px;background:#ffffff;border-radius:18px;overflow:hidden;border:1px solid #e2e8f0;box-shadow:0 14px 40px rgba(15,23,42,0.08);">
          <tr>
            <td style="background:#0f172a;padding:24px 30px;color:#ffffff;">
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">
                <tr>
                  <td valign="middle" style="padding-right:18px;">{{ guardian_logo_block }}</td>
                  <td valign="middle" width="100%">
                    <div style="font-size:13px;letter-spacing:.12em;text-transform:uppercase;color:#93c5fd;font-weight:700;">{{ app_name }}</div>
                    <h1 style="margin:7px 0 0 0;font-size:24px;line-height:1.25;color:#ffffff;">Resultado da análise de e-mail</h1>
                    <p style="margin:7px 0 0 0;font-size:14px;line-height:1.55;color:#cbd5e1;">Relatório automático com base nas evidências encontradas.</p>
                  </td>
                </tr>
              </table>
            </td>
          </tr>

          <!-- Abas/atalhos compatíveis com e-mail: não usam JavaScript -->
          <tr>
            <td style="padding:18px 30px 8px 30px;background:#ffffff;">
              <a href="#overview" style="display:inline-block;text-decoration:none;background:#2563eb;color:#ffffff;border-radius:999px;padding:9px 14px;font-size:13px;font-weight:800;margin:0 7px 7px 0;">Resumo</a>
            </td>
          </tr>

          <tr id="overview">
            <td style="padding:12px 30px 18px 30px;">
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="border:1px solid {{ classification_border }};background:{{ classification_background }};border-radius:16px;">
                <tr>
                  <td style="padding:22px;">
                    <div style="font-size:14px;color:#475569;font-weight:700;margin-bottom:8px;">Classificação</div>
                    <div style="font-size:28px;line-height:1.2;font-weight:800;color:{{ classification_color }};">{{ classification_emoji }} {{ classification_label }}</div>
                    <p style="margin:12px 0 0 0;font-size:15px;line-height:1.6;color:#334155;">{{ summary }}</p>
                  </td>
                </tr>
              </table>
            </td>
          </tr>

          <tr>
            <td style="padding:0 30px 18px 30px;">
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">
                <tr>
                  <td width="50%" valign="top" style="padding:0 8px 0 0;">
                    <div style="border:1px solid #e2e8f0;border-radius:14px;padding:18px;background:#ffffff;">
                      <div style="font-size:13px;color:#64748b;font-weight:700;text-transform:uppercase;letter-spacing:.04em;">Nota de risco</div>
                      <div style="margin-top:8px;font-size:32px;font-weight:900;color:#0f172a;">{{ risk_score }}/10</div>
                      <div style="margin-top:10px;background:#e2e8f0;border-radius:999px;height:10px;overflow:hidden;">
                        <div style="width:{{ risk_percent }}%;height:10px;background:{{ classification_color }};border-radius:999px;"></div>
                      </div>
                    </div>
                  </td>
                  <td width="50%" valign="top" style="padding:0 0 0 8px;">
                    <div style="border:1px solid #e2e8f0;border-radius:14px;padding:18px;background:#ffffff;">
                      <div style="font-size:13px;color:#64748b;font-weight:700;text-transform:uppercase;letter-spacing:.04em;">Confiança</div>
                      <div style="margin-top:8px;font-size:32px;font-weight:900;color:#0f172a;">{{ confidence_percent }}%</div>
                      <p style="margin:8px 0 0 0;font-size:13px;line-height:1.5;color:#64748b;">Baseada na quantidade e força das evidências.</p>
                    </div>
                  </td>
                </tr>
              </table>
            </td>
          </tr>

          <tr>
            <td style="padding:0 30px 18px 30px;">
              <div style="border:1px solid #e2e8f0;border-radius:14px;padding:18px;background:#ffffff;">
                <h2 style="margin:0 0 12px 0;font-size:18px;color:#0f172a;">Dados analisados</h2>
                <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="font-size:14px;line-height:1.55;color:#334155;">
                  <tr><td style="padding:5px 0;color:#64748b;width:110px;">Remetente</td><td style="padding:5px 0;"><strong>{{ sender }}</strong></td></tr>
                  <tr><td style="padding:5px 0;color:#64748b;width:110px;">Assunto</td><td style="padding:5px 0;">{{ subject }}</td></tr>
                  <tr><td style="padding:5px 0;color:#64748b;width:110px;">Links</td><td style="padding:5px 0;">{{ links_total }}</td></tr>
                  <tr><td style="padding:5px 0;color:#64748b;width:110px;">PDFs</td><td style="padding:5px 0;">{{ pdfs_total }}</td></tr>
                  <tr><td style="padding:5px 0;color:#64748b;width:110px;">Imagens</td><td style="padding:5px 0;">{{ images_total }}</td></tr>
                  <tr><td style="padding:5px 0;color:#64748b;width:110px;">Arquivos</td><td style="padding:5px 0;">{{ files_total }}</td></tr>
                </table>
              </div>
            </td>
          </tr>

          <tr>
            <td style="padding:0 30px 18px 30px;">
              <div style="border:1px solid #e2e8f0;border-radius:14px;padding:18px;background:#ffffff;">
                <h2 style="margin:0 0 12px 0;font-size:18px;color:#0f172a;">Principais evidências</h2>
                {{ evidence_items }}
              </div>
            </td>
          </tr>

          {{ links_section }}
          {{ pdfs_section }}


          <tr>
            <td style="padding:0 30px 22px 30px;">
              <div style="border:1px solid #dbeafe;border-radius:14px;padding:18px;background:#eff6ff;">
                <h2 style="margin:0 0 12px 0;font-size:18px;color:#1e3a8a;">Recomendações</h2>
                {{ recommendations }}
              </div>
            </td>
          </tr>

          {{ report_button }}

          <tr>
            <td style="padding:18px 30px 28px 30px;border-top:1px solid #e2e8f0;background:#f8fafc;">
              <p style="margin:0;font-size:12px;line-height:1.55;color:#64748b;">
                Esta análise é automática e serve como apoio à decisão. Ela não substitui a confirmação por canais oficiais da instituição envolvida.
                Em caso de dúvida, acesse o site oficial digitando o endereço manualmente ou entre em contato por telefone oficial.
              </p>
              <p style="margin:10px 0 0 0;font-size:12px;line-height:1.55;color:#94a3b8;">
                Gerado em {{ created_at }} · {{ app_name }}
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>
"""

DEFAULT_TEXT_TEMPLATE = """{{ app_name }} - Resultado da análise de e-mail

Classificação: {{ classification_label }}
Nota de risco: {{ risk_score }}/10
Confiança: {{ confidence_percent }}%

Resumo:
{{ summary }}

Dados analisados:
- Remetente: {{ sender }}
- Assunto: {{ subject }}
- Links: {{ links_total }}
- PDFs: {{ pdfs_total }}
- Imagens: {{ images_total }}
- Arquivos: {{ files_total }}

Principais evidências:
{{ evidence_items_text }}


Recomendações:
{{ recommendations_text }}

Análise completa:
{{ report_url }}

Aviso: esta análise é automática e serve como apoio à decisão. Em caso de dúvida, confirme por canais oficiais.
Gerado em {{ created_at }}.
"""


# ==========================================================
# HELPERS GERAIS
# ==========================================================

def escape_html(value: Any) -> str:
    if value is None:
        return "-"
    return html.escape(str(value), quote=True)


def as_plain_text(value: Any) -> str:
    if value is None:
        return "-"
    text = str(value)
    text = re.sub(r"\s+", " ", text).strip()
    return text or "-"


def truncate(value: Any, limit: int = 140) -> str:
    text = as_plain_text(value)
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)].rstrip() + "..."


def as_float(value: Any, default: float = 0.0) -> float:
    try:
        if value is None or value == "":
            return default
        return float(value)
    except Exception:
        return default


def as_int(value: Any, default: int = 0) -> int:
    try:
        if value is None or value == "":
            return default
        return int(float(value))
    except Exception:
        return default


def human_size(size_bytes: Any) -> str:
    size = as_float(size_bytes, 0.0)
    units = ["B", "KB", "MB", "GB", "TB"]
    index = 0
    while size >= 1024 and index < len(units) - 1:
        size /= 1024
        index += 1
    if index == 0:
        return f"{int(size)} {units[index]}"
    return f"{size:.1f} {units[index]}"


def now_label() -> str:
    return datetime.now().strftime("%d/%m/%Y %H:%M")


def get_nested(data: Mapping[str, Any], path: str, default: Any = None) -> Any:
    current: Any = data
    for part in path.split("."):
        if isinstance(current, Mapping) and part in current:
            current = current[part]
        else:
            return default
    return current


def get_stats_total(report: Mapping[str, Any], key: str) -> int:
    return as_int(get_nested(report, f"stats.{key}"), 0)


def get_classification_style(report: Mapping[str, Any]) -> Dict[str, str]:
    classification = str(report.get("classification") or "unknown")
    return CLASSIFICATION_STYLES.get(classification, CLASSIFICATION_STYLES["unknown"])


def sort_evidence(evidence: Sequence[Mapping[str, Any]]) -> List[Mapping[str, Any]]:
    def weight(item: Mapping[str, Any]) -> float:
        risk = as_float(item.get("risk"), 0.0)
        confidence = as_float(item.get("confidence"), 0.0)
        # Evidências protetivas são úteis, mas depois das evidências de risco.
        if risk < 0:
            return abs(risk) * confidence * 0.55
        return risk * confidence

    return sorted(evidence, key=weight, reverse=True)


def email_safe_summary(report: Mapping[str, Any]) -> str:
    """Resumo compacto para o e-mail. Detalhes do antivírus ficam apenas no site."""
    classification = str(report.get("classification") or "unknown")
    evidence = report.get("evidence") or []
    visible = [
        e for e in evidence
        if isinstance(e, Mapping)
        and str(e.get("type") or "").lower() not in {"antivirus", "yara", "hash", "archive", "static"}
        and as_float(e.get("risk"), 0.0) > 0
    ]
    visible = sort_evidence(visible)[:3]

    if classification == "high_risk":
        prefix = "A análise encontrou sinais relevantes de risco"
    elif classification == "medium_risk":
        prefix = "A análise encontrou alguns sinais que merecem atenção"
    elif classification == "low_risk":
        prefix = "A análise não encontrou sinais fortes de golpe"
    else:
        prefix = "A análise foi concluída"

    labels = [as_plain_text(item.get("label") or "").lower() for item in visible]
    labels = [label for label in labels if label and label != "-"]
    if labels:
        if len(labels) == 1:
            return f"{prefix}, principalmente por {labels[0]}. Consulte a análise completa no site para os detalhes técnicos."
        return f"{prefix}, principalmente por " + ", ".join(labels[:-1]) + f" e {labels[-1]}. Consulte a análise completa no site para os detalhes técnicos."

    return prefix + ". Consulte a análise completa no site para os detalhes técnicos."


def render_template_string(template: str, context: Mapping[str, Any]) -> str:
    """
    Substitui placeholders simples no formato {{ nome }}.

    Observação: valores HTML já devem estar prontos no contexto. Para campos simples,
    monte o contexto com `escape_html` antes de chamar esta função.
    """
    pattern = re.compile(r"\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}")

    def replace(match: re.Match[str]) -> str:
        key = match.group(1)
        value = context.get(key, "")
        return "" if value is None else str(value)

    return pattern.sub(replace, template)


def load_template(path: Optional[str | Path], fallback: str) -> str:
    if not path:
        return fallback
    file_path = Path(path)
    if not file_path.exists():
        return fallback
    return file_path.read_text(encoding="utf-8")


def default_template_path(template_name: str) -> Path:
    return Path(DEFAULT_TEMPLATE_DIR) / template_name


# ==========================================================
# RENDERIZAÇÃO DE BLOCOS HTML
# ==========================================================

def render_empty_html(message: str) -> str:
    return (
        '<p style="margin:0;font-size:14px;line-height:1.55;color:#64748b;">'
        + escape_html(message)
        + "</p>"
    )


def render_evidence_items_html(report: Mapping[str, Any], limit: int = 8) -> str:
    evidence = report.get("evidence") or []
    if not isinstance(evidence, Sequence) or not evidence:
        return render_empty_html("Nenhuma evidência específica foi encontrada.")

    visible = [
        e for e in evidence
        if isinstance(e, Mapping) and str(e.get("type") or "").lower() not in {"antivirus", "yara", "hash", "archive", "static"}
    ]
    if not visible:
        return render_empty_html("Nenhuma evidência específica foi encontrada.")

    rows: List[str] = []
    for item in sort_evidence(visible)[:limit]:
        severity = str(item.get("severity") or "info")
        severity_style = SEVERITY_STYLES.get(severity, SEVERITY_STYLES["info"])
        item_type = str(item.get("type") or "info")
        type_label = TYPE_LABELS.get(item_type, item_type.capitalize())
        label = escape_html(item.get("label") or "Evidência")
        description = escape_html(item.get("description") or "")
        value = item.get("value")
        risk = as_float(item.get("risk"), 0.0)
        risk_label = f"{risk:+.1f}" if risk else "0.0"

        value_html = ""
        if value not in (None, ""):
            value_html = (
                '<div style="margin-top:6px;font-size:12px;color:#64748b;word-break:break-word;">'
                f"<strong>Valor:</strong> {escape_html(truncate(value, 220))}"
                "</div>"
            )

        rows.append(
            f"""
            <div style="border:1px solid #e2e8f0;border-radius:12px;padding:14px;margin:0 0 10px 0;background:#ffffff;">
              <div style="margin-bottom:6px;">
                <span style="display:inline-block;padding:4px 8px;border-radius:999px;background:#f1f5f9;color:#334155;font-size:12px;font-weight:700;">{escape_html(type_label)}</span>
                <span style="display:inline-block;padding:4px 8px;border-radius:999px;background:{severity_style['background']};color:{severity_style['color']};font-size:12px;font-weight:700;">{escape_html(severity_style['label'])}</span>
                <span style="display:inline-block;padding:4px 8px;border-radius:999px;background:#f8fafc;color:#64748b;font-size:12px;font-weight:700;">Risco {escape_html(risk_label)}</span>
              </div>
              <div style="font-size:15px;font-weight:800;color:#0f172a;line-height:1.35;">{label}</div>
              <div style="margin-top:5px;font-size:14px;line-height:1.55;color:#475569;">{description}</div>
              {value_html}
            </div>
            """
        )

    return "\n".join(rows)


def render_links_section_html(report: Mapping[str, Any], limit: int = 8) -> str:
    links = report.get("links") or []
    if not isinstance(links, Sequence) or not links:
        return ""

    items: List[str] = []
    for link in [l for l in links if isinstance(l, Mapping)][:limit]:
        url = link.get("url") or "-"
        domain = link.get("domain") or "-"
        reputation = link.get("reputation") or {}
        rep_label = "Sem reputação local"
        if isinstance(reputation, Mapping) and reputation.get("label"):
            rep_label = str(reputation.get("label"))

        items.append(
            f"""
            <tr>
              <td style="padding:10px 0;border-top:1px solid #e2e8f0;font-size:13px;line-height:1.45;color:#334155;word-break:break-word;">
                <strong>{escape_html(domain)}</strong><br>
                <span style="color:#64748b;">{escape_html(truncate(url, 180))}</span>
              </td>
              <td align="right" style="padding:10px 0;border-top:1px solid #e2e8f0;font-size:12px;color:#64748b;white-space:nowrap;">{escape_html(rep_label)}</td>
            </tr>
            """
        )

    return f"""
    <tr>
      <td style="padding:0 30px 18px 30px;">
        <div style="border:1px solid #e2e8f0;border-radius:14px;padding:18px;background:#ffffff;">
          <h2 style="margin:0 0 12px 0;font-size:18px;color:#0f172a;">Links encontrados</h2>
          <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">
            {''.join(items)}
          </table>
        </div>
      </td>
    </tr>
    """


def render_pdfs_section_html(report: Mapping[str, Any], limit: int = 8) -> str:
    pdfs = report.get("pdfs") or []
    if not isinstance(pdfs, Sequence) or not pdfs:
        return ""

    items: List[str] = []
    for pdf in [p for p in pdfs if isinstance(p, Mapping)][:limit]:
        filename = pdf.get("filename") or "arquivo.pdf"
        size = human_size(pdf.get("size_bytes")) if pdf.get("size_bytes") is not None else "-"
        sha = pdf.get("sha256") or "-"
        reputation = pdf.get("reputation") or {}
        rep_label = "Sem reputação local"
        if isinstance(reputation, Mapping) and reputation.get("label"):
            rep_label = str(reputation.get("label"))

        items.append(
            f"""
            <tr>
              <td style="padding:10px 0;border-top:1px solid #e2e8f0;font-size:13px;line-height:1.45;color:#334155;word-break:break-word;">
                <strong>{escape_html(filename)}</strong><br>
                <span style="color:#64748b;">Tamanho: {escape_html(size)} · SHA256: {escape_html(truncate(sha, 24))}</span>
              </td>
              <td align="right" style="padding:10px 0;border-top:1px solid #e2e8f0;font-size:12px;color:#64748b;white-space:nowrap;">{escape_html(rep_label)}</td>
            </tr>
            """
        )

    return f"""
    <tr>
      <td style="padding:0 30px 18px 30px;">
        <div style="border:1px solid #e2e8f0;border-radius:14px;padding:18px;background:#ffffff;">
          <h2 style="margin:0 0 12px 0;font-size:18px;color:#0f172a;">PDFs analisados</h2>
          <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">
            {''.join(items)}
          </table>
        </div>
      </td>
    </tr>
    """


def render_recommendations_html(report: Mapping[str, Any]) -> str:
    recommendations = report.get("recommendations") or []
    if not isinstance(recommendations, Sequence) or not recommendations:
        return render_empty_html("Confirme a origem do e-mail por canais oficiais antes de clicar ou informar dados.")

    items = []
    for recommendation in recommendations[:8]:
        items.append(
            '<li style="margin:0 0 8px 0;font-size:14px;line-height:1.55;color:#1e3a8a;">'
            + escape_html(recommendation)
            + "</li>"
        )
    return '<ul style="margin:0;padding:0 0 0 20px;">' + "".join(items) + "</ul>"


def render_report_button_html(report: Mapping[str, Any]) -> str:
    report_url = as_plain_text(report.get("report_url") or "")
    if not report_url or report_url == "-":
        return ""

    return f"""
    <tr>
      <td align="center" style="padding:4px 30px 28px 30px;">
        <a href="{escape_html(report_url)}" style="display:inline-block;background:#2563eb;color:#ffffff;text-decoration:none;font-size:15px;font-weight:800;border-radius:999px;padding:14px 22px;">Ver análise completa</a>
        <p style="margin:12px 0 0 0;font-size:12px;line-height:1.45;color:#64748b;word-break:break-word;">{escape_html(report_url)}</p>
      </td>
    </tr>
    """


# ==========================================================
# BLOCOS TEXTO PURO
# ==========================================================

def render_evidence_items_text(report: Mapping[str, Any], limit: int = 8) -> str:
    evidence = report.get("evidence") or []
    if not isinstance(evidence, Sequence) or not evidence:
        return "- Nenhuma evidência específica foi encontrada."

    visible = [
        e for e in evidence
        if isinstance(e, Mapping) and str(e.get("type") or "").lower() not in {"antivirus", "yara", "hash", "archive", "static"}
    ]
    if not visible:
        return "- Nenhuma evidência específica foi encontrada."

    lines: List[str] = []
    for item in sort_evidence(visible)[:limit]:
        label = as_plain_text(item.get("label") or "Evidência")
        description = as_plain_text(item.get("description") or "")
        risk = as_float(item.get("risk"), 0.0)
        value = as_plain_text(item.get("value")) if item.get("value") not in (None, "") else ""
        line = f"- {label} (risco {risk:+.1f}): {description}"
        if value:
            line += f" | Valor: {truncate(value, 160)}"
        lines.append(line)
    return "\n".join(lines)


def render_recommendations_text(report: Mapping[str, Any]) -> str:
    recommendations = report.get("recommendations") or []
    if not isinstance(recommendations, Sequence) or not recommendations:
        return "- Confirme a origem do e-mail por canais oficiais antes de clicar ou informar dados."
    return "\n".join(f"- {as_plain_text(item)}" for item in recommendations[:8])


# ==========================================================
# LOGO
# ==========================================================

def _logo_fallback_block() -> str:
    return (
        '<div style="width:58px;height:58px;border-radius:16px;background:#1d4ed8;'
        'color:#ffffff;font-size:12px;line-height:58px;text-align:center;font-weight:900;">G</div>'
    )


def build_guardian_logo_block(src: str = "") -> str:
    if not src:
        return _logo_fallback_block()
    return (
        f'<img src="{escape_html(src)}" alt="Guardian AI" width="58" height="58" '
        'style="display:block;width:58px;height:58px;object-fit:contain;border:0;border-radius:14px;">'
    )


def get_email_logo_path() -> Optional[Path]:
    path = Path(EMAIL_LOGO_PATH).expanduser()
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    path = path.resolve()
    if path.exists() and path.is_file():
        return path
    return None


# ==========================================================
# CONTEXTO E RENDER PRINCIPAL
# ==========================================================

def build_template_context(report: Mapping[str, Any], extra_context: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    style = get_classification_style(report)
    risk_score = round(as_float(report.get("risk_score"), 0.0), 1)
    risk_percent = max(0, min(100, int(round(risk_score * 10))))
    classification = str(report.get("classification") or "unknown")
    classification_label = as_plain_text(report.get("classification_label") or style["label"])

    created_at = as_plain_text(report.get("created_at") or now_label())
    # Se vier ISO, deixa mais amigável quando possível.
    try:
        if "T" in created_at and len(created_at) >= 16:
            parsed = datetime.fromisoformat(created_at)
            created_at = parsed.strftime("%d/%m/%Y %H:%M")
    except Exception:
        pass

    context: Dict[str, Any] = {
        "app_name": escape_html(APP_NAME),
        "title": escape_html(report.get("title") or f"Análise {APP_NAME}"),
        "classification": escape_html(classification),
        "classification_label": escape_html(classification_label),
        "classification_color": style["color"],
        "classification_background": style["background"],
        "classification_border": style["border"],
        "classification_emoji": escape_html(style["emoji"]),
        "risk_score": escape_html(f"{risk_score:.1f}"),
        "risk_percent": risk_percent,
        "confidence_percent": escape_html(report.get("confidence_percent") or int(round(as_float(report.get("confidence_score"), 0.0) * 100))),
        "summary": escape_html(email_safe_summary(report)),
        "sender": escape_html(report.get("sender") or "Remetente não identificado"),
        "subject": escape_html(report.get("subject") or "(sem assunto)"),
        "sender_domain": escape_html(report.get("sender_domain") or "-"),
        "links_total": escape_html(get_stats_total(report, "links_total") or len(report.get("links") or [])),
        "pdfs_total": escape_html(get_stats_total(report, "pdfs_total") or len(report.get("pdfs") or [])),
        "images_total": escape_html(get_stats_total(report, "images_total") or len(report.get("images") or [])),
        "files_total": escape_html(get_stats_total(report, "files_total") or len(report.get("files") or [])),
        "evidence_total": escape_html(get_stats_total(report, "evidence_total") or len(report.get("evidence") or [])),
        "guardian_logo_block": build_guardian_logo_block(EMAIL_LOGO_URL),
        "created_at": escape_html(created_at),
        "public_code": escape_html(report.get("public_code") or ""),
        "report_url": escape_html(report.get("report_url") or DEFAULT_PUBLIC_BASE_URL),
        "support_email": escape_html(SUPPORT_EMAIL),
    }

    # Blocos HTML prontos.
    context["evidence_items"] = render_evidence_items_html(report)
    context["links_section"] = render_links_section_html(report)
    context["pdfs_section"] = render_pdfs_section_html(report)
    context["recommendations"] = render_recommendations_html(report)
    context["report_button"] = render_report_button_html(report)

    # Blocos texto puro.
    context["evidence_items_text"] = render_evidence_items_text(report)
    context["recommendations_text"] = render_recommendations_text(report)
    # Detalhes do Guardian Antivirus são exibidos somente no relatório web.
    # Mantemos os placeholders vazios para compatibilidade com templates antigos.
    context["malware_tab"] = ""
    context["malware_section"] = ""
    context["malware_analysis_text"] = ""

    if extra_context:
        context.update(dict(extra_context))

    return context


def render_report_html(
    report: Mapping[str, Any],
    template_path: Optional[str | Path] = None,
    extra_context: Optional[Mapping[str, Any]] = None,
) -> str:
    """Renderiza o relatório em HTML."""
    template = load_template(template_path or default_template_path(DEFAULT_HTML_TEMPLATE_NAME), DEFAULT_HTML_TEMPLATE)
    context = build_template_context(report, extra_context=extra_context)
    return render_template_string(template, context)


def render_report_text(
    report: Mapping[str, Any],
    template_path: Optional[str | Path] = None,
    extra_context: Optional[Mapping[str, Any]] = None,
) -> str:
    """Renderiza o relatório em texto puro."""
    template = load_template(template_path or default_template_path(DEFAULT_TEXT_TEMPLATE_NAME), DEFAULT_TEXT_TEMPLATE)
    context = build_template_context(report, extra_context=extra_context)
    text = render_template_string(template, context)
    # Remove escapes HTML apenas para texto puro.
    return html.unescape(text).strip() + "\n"


def render_email_report(
    report: Mapping[str, Any],
    html_template_path: Optional[str | Path] = None,
    text_template_path: Optional[str | Path] = None,
    extra_context: Optional[Mapping[str, Any]] = None,
) -> Dict[str, str]:
    """Retorna um dicionário com html e text."""
    return {
        "html": render_report_html(report, template_path=html_template_path, extra_context=extra_context),
        "text": render_report_text(report, template_path=text_template_path, extra_context=extra_context),
    }


# ==========================================================
# EMAILMESSAGE PRONTO PARA SMTP
# ==========================================================

def build_report_subject(original_subject: Optional[str], report: Mapping[str, Any]) -> str:
    classification_label = as_plain_text(report.get("classification_label") or "Análise concluída")
    subject = as_plain_text(original_subject or report.get("subject") or "e-mail analisado")
    if subject.lower().startswith("re:"):
        subject = subject[3:].strip()
    return f"Resultado Guardian: {classification_label} - {truncate(subject, 80)}"


def build_report_email_message(
    *,
    from_email: str,
    to_email: str,
    report: Mapping[str, Any],
    original_subject: Optional[str] = None,
    original_message_id: Optional[str] = None,
    html_template_path: Optional[str | Path] = None,
    text_template_path: Optional[str | Path] = None,
    reply_mode: bool = True,
) -> EmailMessage:
    """
    Cria um EmailMessage com texto puro + HTML.

    Esta função não envia o e-mail. Ela só monta a mensagem para o SMTP.
    """
    if not from_email:
        raise ValueError("from_email é obrigatório.")
    if not to_email:
        raise ValueError("to_email é obrigatório.")

    logo_path = get_email_logo_path()
    logo_cid = make_msgid(domain="guardian.local") if logo_path else None
    logo_src = ("cid:" + logo_cid.strip("<>")) if logo_cid else EMAIL_LOGO_URL

    rendered = render_email_report(
        report,
        html_template_path=html_template_path,
        text_template_path=text_template_path,
        extra_context={"guardian_logo_block": build_guardian_logo_block(logo_src)},
    )

    msg = EmailMessage()
    msg["From"] = from_email
    msg["To"] = to_email
    msg["Subject"] = build_report_subject(original_subject, report)
    msg["Message-ID"] = make_msgid(domain=from_email.split("@")[-1] if "@" in from_email else None)
    msg["Auto-Submitted"] = "auto-replied"
    msg["X-GUARDIAN-AI"] = "report"

    if reply_mode and original_message_id:
        msg["In-Reply-To"] = original_message_id
        msg["References"] = original_message_id

    msg.set_content(rendered["text"])
    msg.add_alternative(rendered["html"], subtype="html")

    if logo_path and logo_cid:
        mime_type, _ = mimetypes.guess_type(str(logo_path))
        maintype, subtype = (mime_type or "image/png").split("/", 1)
        html_part = msg.get_payload()[-1]
        html_part.add_related(
            logo_path.read_bytes(),
            maintype=maintype,
            subtype=subtype,
            cid=logo_cid,
            filename=logo_path.name,
            disposition="inline",
        )

    return msg


# ==========================================================
# GERAR ARQUIVOS DE TEMPLATE EDITÁVEIS
# ==========================================================

def ensure_default_email_templates(
    template_dir: str | Path = DEFAULT_TEMPLATE_DIR,
    *,
    overwrite: bool = False,
) -> Dict[str, str]:
    """
    Cria templates editáveis em templates/emails/.

    Use uma vez no projeto:
        python email_report_renderer.py --write-templates
    """
    root = Path(template_dir)
    root.mkdir(parents=True, exist_ok=True)

    html_path = root / DEFAULT_HTML_TEMPLATE_NAME
    text_path = root / DEFAULT_TEXT_TEMPLATE_NAME

    if overwrite or not html_path.exists():
        html_path.write_text(DEFAULT_HTML_TEMPLATE, encoding="utf-8")
    if overwrite or not text_path.exists():
        text_path.write_text(DEFAULT_TEXT_TEMPLATE, encoding="utf-8")

    return {
        "html": str(html_path),
        "text": str(text_path),
    }


# ==========================================================
# CLI PARA TESTE
# ==========================================================

def _sample_report() -> Dict[str, Any]:
    return {
        "title": "Análise Guardian AI - Grande chance de golpe",
        "classification": "high_risk",
        "classification_label": "Grande chance de golpe",
        "risk_score": 8.4,
        "confidence_score": 0.86,
        "confidence_percent": 86,
        "summary": "O e-mail apresenta sinais fortes de golpe, principalmente por linguagem de urgência, link suspeito e PDF em contexto de cobrança.",
        "sender": "financeiro@exemplo-suspeito.com",
        "sender_domain": "exemplo-suspeito.com",
        "subject": "Sua conta será bloqueada hoje",
        "report_url": "https://guardian.ai/r/abc123xyz",
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "stats": {
            "links_total": 1,
            "pdfs_total": 1,
            "images_total": 0,
            "evidence_total": 4,
        },
        "evidence": [
            {
                "type": "text",
                "label": "Linguagem de urgência",
                "risk": 1.5,
                "confidence": 0.72,
                "description": "O texto pressiona o usuário a agir rapidamente.",
                "severity": "medium",
            },
            {
                "type": "link",
                "label": "Link sem reputação conhecida",
                "risk": 1.2,
                "confidence": 0.6,
                "description": "O domínio do link não aparece como legítimo na base local.",
                "value": "https://exemplo-suspeito.com/login",
                "severity": "medium",
            },
            {
                "type": "pdf",
                "label": "PDF em contexto de cobrança/pagamento",
                "risk": 1.3,
                "confidence": 0.68,
                "description": "O e-mail contém PDF e menciona pagamento.",
                "severity": "medium",
            },
        ],
        "links": [
            {"url": "https://exemplo-suspeito.com/login", "domain": "exemplo-suspeito.com", "reputation": None},
        ],
        "pdfs": [
            {"filename": "boleto.pdf", "size_bytes": 182000, "sha256": "abc123" * 10, "reputation": None},
        ],
        "images": [],
        "recommendations": [
            "Não clique em links, não abra anexos e não responda este e-mail até verificar com a instituição por canal oficial.",
            "Confirme a informação acessando o site oficial digitando o endereço manualmente no navegador.",
            "Antes de pagar boletos, confira beneficiário, valor e instituição por outro canal.",
        ],
    }


def _main() -> None:
    parser = argparse.ArgumentParser(description="Renderizador de relatórios de e-mail do Guardian AI")
    parser.add_argument("--input", help="Arquivo JSON com o report do guardian_analyzer.py")
    parser.add_argument("--output-html", help="Caminho para salvar HTML renderizado")
    parser.add_argument("--output-text", help="Caminho para salvar texto renderizado")
    parser.add_argument("--write-templates", action="store_true", help="Cria templates editáveis em templates/emails/")
    parser.add_argument("--overwrite", action="store_true", help="Sobrescreve templates existentes ao usar --write-templates")
    parser.add_argument("--sample", action="store_true", help="Usa um report de exemplo")
    args = parser.parse_args()

    if args.write_templates:
        paths = ensure_default_email_templates(overwrite=args.overwrite)
        print(json.dumps(paths, indent=2, ensure_ascii=False))
        return

    if args.sample:
        report = _sample_report()
    elif args.input:
        report = json.loads(Path(args.input).read_text(encoding="utf-8"))
    else:
        parser.error("Use --input, --sample ou --write-templates")
        return

    rendered = render_email_report(report)

    if args.output_html:
        Path(args.output_html).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output_html).write_text(rendered["html"], encoding="utf-8")
    else:
        print(rendered["html"])

    if args.output_text:
        Path(args.output_text).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output_text).write_text(rendered["text"], encoding="utf-8")


if __name__ == "__main__":
    _main()
