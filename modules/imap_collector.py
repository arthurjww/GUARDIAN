"""
GUARDIAN AI - IMAP Email Collector
==================================

Este módulo monitora uma caixa de entrada por IMAP, processa e-mails recebidos,
salva as evidências no banco, executa a análise do Guardian e responde ao usuário
com um relatório HTML + texto puro.

Fluxo principal:
1. Buscar e-mails novos/não lidos no IMAP;
2. Extrair remetente, assunto, corpo, links, PDFs e imagens;
3. Salvar tudo nas tabelas guardian_*;
4. Chamar guardian_analyzer.analyze_email_by_id(email_id);
5. Montar o relatório com email_report_renderer.build_report_email_message();
6. Enviar resposta por SMTP;
7. Marcar o e-mail como processado e lido.

Variáveis .env aceitas:
    EMAIL_USER / email_user
    EMAIL_PASS / pass_user
    EMAIL_HOST=imap.gmail.com
    EMAIL_PORT=993
    EMAIL_FOLDER=inbox
    EMAIL_SEARCH=UNSEEN
    SMTP_HOST=smtp.gmail.com
    SMTP_SSL_PORT=465
    SMTP_TLS_PORT=587
    CHECK_INTERVAL=5
    PROCESSED_FILE=processed_emails.json
    GUARDIAN_PUBLIC_BASE_URL=https://guardian.ai
"""

from __future__ import annotations

import email
import hashlib
import imaplib
import json
import os
import re
import smtplib
import time
import traceback
from datetime import datetime
from email import policy
from email.header import decode_header
from email.message import EmailMessage, Message
from email.utils import parseaddr
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set
from urllib.parse import urlparse

from dotenv import load_dotenv

load_dotenv(os.getenv("GUARDIAN_ENV_PATH") or None)

# Compatível tanto com projetos que usam db.py na raiz quanto modules/db.py.
try:  # pragma: no cover
    from db import (  # type: ignore
        init_db,
        save_email,
        save_pdf,
        save_log,
        save_guardian_link,
        save_guardian_image,
        save_guardian_file,
        get_email_id_by_message_id,
        email_has_report,
    )
except Exception:  # pragma: no cover
    from modules.db import (  # type: ignore
        init_db,
        save_email,
        save_pdf,
        save_log,
        save_guardian_link,
        save_guardian_image,
        save_guardian_file,
        get_email_id_by_message_id,
        email_has_report,
    )

from guardian_ingestion import message_content, register_submission
from guardian_analyzer import analyze_email_by_id
from email_report_renderer import (
    build_report_email_message,
    ensure_default_email_templates,
)

try:  # opcional: melhora conversão HTML -> texto
    from bs4 import BeautifulSoup  # type: ignore
except Exception:  # pragma: no cover
    BeautifulSoup = None


try:
    from email_header_analyzer import save_email_headers
    from realtime_events import publish_event
except Exception:  # pragma: no cover
    save_email_headers = None
    publish_event = None


# ==========================================================
# CONFIGURAÇÕES
# ==========================================================

load_dotenv()

EMAIL_HOST = os.getenv("EMAIL_HOST", "imap.gmail.com")
EMAIL_PORT = int(os.getenv("EMAIL_PORT", "993"))
EMAIL_FOLDER = os.getenv("EMAIL_FOLDER", "INBOX")
# Use ALL por padrão. O Guardian já deduplica por UID/processados e Message-ID no banco,
# então depender de UNSEEN pode fazer mensagens legítimas serem ignoradas caso outro
# cliente (webmail/celular) as marque como lidas antes do coletor.
EMAIL_SEARCH = os.getenv("EMAIL_SEARCH", "ALL")
EMAIL_PROCESS_LIMIT = int(os.getenv("EMAIL_PROCESS_LIMIT", "50"))
IMAP_DEBUG = os.getenv("GUARDIAN_IMAP_DEBUG", "0") == "1"
ALLOW_SELF_TEST = os.getenv("GUARDIAN_ALLOW_SELF_TEST", "0") == "1"

SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_SSL_PORT = int(os.getenv("SMTP_SSL_PORT", "465"))
SMTP_TLS_PORT = int(os.getenv("SMTP_TLS_PORT", "587"))

EMAIL_USER = os.getenv("EMAIL_USER") or os.getenv("email_user")
EMAIL_PASS = os.getenv("EMAIL_PASS") or os.getenv("pass_user")

CHECK_INTERVAL = int(os.getenv("CHECK_INTERVAL", "5"))
PROCESSED_FILE = os.getenv("PROCESSED_FILE", "processed_emails.json")

RAW_EMAIL_STORAGE_DIR = os.getenv("RAW_EMAIL_STORAGE_DIR", "storage/raw_emails")
PDF_STORAGE_DIR = os.getenv("PDF_STORAGE_DIR", "storage/pdfs")
IMAGE_STORAGE_DIR = os.getenv("IMAGE_STORAGE_DIR", "storage/images")
FILE_STORAGE_DIR = os.getenv("FILE_STORAGE_DIR", "storage/files")

MAX_BODY_CHARS = int(os.getenv("GUARDIAN_MAX_BODY_CHARS", "50000"))
MAX_ATTACHMENT_BYTES = int(
    os.getenv("GUARDIAN_MAX_ATTACHMENT_BYTES", str(25 * 1024 * 1024))
)
PUBLIC_BASE_URL = os.getenv("GUARDIAN_PUBLIC_BASE_URL", "https://guardian.ai")

MARK_AS_SEEN_AFTER_PROCESSING = os.getenv("GUARDIAN_MARK_SEEN", "1") == "1"
SEND_REPORT_EMAIL = os.getenv("GUARDIAN_SEND_REPORT_EMAIL", "1") == "1"

URL_REGEX = re.compile(
    r"https?://[^\s<>\"]+|www\.[^\s<>\"]+",
    re.IGNORECASE,
)

IGNORE_SENDERS = [
    "no-reply",
    "noreply",
    "mailer-daemon",
    "postmaster",
]


# ==========================================================
# UTILITÁRIOS
# ==========================================================


def load_processed() -> Set[str]:
    if not os.path.exists(PROCESSED_FILE):
        return set()

    try:
        with open(PROCESSED_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return {str(item) for item in data}
    except Exception:
        return set()


def save_processed(processed: Iterable[str]) -> None:
    (
        Path(PROCESSED_FILE).parent.mkdir(parents=True, exist_ok=True)
        if Path(PROCESSED_FILE).parent != Path(".")
        else None
    )
    with open(PROCESSED_FILE, "w", encoding="utf-8") as f:
        json.dump(sorted(set(processed)), f, indent=2, ensure_ascii=False)


def get_uidvalidity(mail: imaplib.IMAP4_SSL, folder: str) -> str:
    """Retorna UIDVALIDITY da pasta atual. UIDs só são únicos dentro deste escopo."""
    try:
        status, data = mail.status(folder, "(UIDVALIDITY)")
        if status == "OK" and data and data[0]:
            match = re.search(rb"UIDVALIDITY\s+(\d+)", data[0])
            if match:
                return match.group(1).decode("ascii", errors="ignore")
    except Exception:
        if IMAP_DEBUG:
            traceback.print_exc()
    return "unknown"


def processed_uid_key(uidvalidity: str, eid: bytes | str) -> str:
    if isinstance(eid, bytes):
        uid = eid.decode(errors="ignore")
    else:
        uid = str(eid)
    return f"{EMAIL_HOST}:{EMAIL_USER}:{EMAIL_FOLDER}:{uidvalidity}:{uid}"


def is_processed_uid(processed: Set[str], uidvalidity: str, eid: bytes | str) -> bool:
    """Ignora entradas legadas contendo somente o UID numérico."""
    return processed_uid_key(uidvalidity, eid) in processed


def mark_processed_uid(processed: Set[str], uidvalidity: str, eid: bytes | str) -> None:
    processed.add(processed_uid_key(uidvalidity, eid))
    save_processed(processed)


def decode_header_value(value: Optional[str], default: str = "") -> str:
    if not value:
        return default

    decoded = ""
    for text, charset in decode_header(value):
        if isinstance(text, bytes):
            decoded += text.decode(charset or "utf-8", errors="ignore")
        else:
            decoded += str(text)

    return decoded.strip() or default


def decode_subject(subject: Optional[str]) -> str:
    return decode_header_value(subject, "(sem assunto)")


def safe_filename(filename: Optional[str], default: str = "arquivo") -> str:
    filename = decode_header_value(filename, default) if filename else default
    filename = filename.replace("/", "_").replace("\\", "_")
    filename = re.sub(r"[^a-zA-Z0-9_.-]", "_", filename)
    filename = filename.strip("._") or default
    return filename[:180]


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def normalize_url(url: str) -> Optional[str]:
    if not url:
        return None

    url = url.strip().rstrip(".,);]}>\"'")

    if url.startswith("www."):
        url = "https://" + url

    if not url.startswith(("http://", "https://")):
        return None

    return url


def extract_links(text: str) -> List[str]:
    if not text:
        return []

    links: List[str] = []
    for raw in URL_REGEX.findall(text):
        url = normalize_url(raw)
        if url and url not in links:
            links.append(url)
    return links


def extract_domain_from_url(url: str) -> Optional[str]:
    try:
        parsed = urlparse(normalize_url(url) or url)
        domain = parsed.netloc.lower().strip()
        if domain.startswith("www."):
            domain = domain[4:]
        return domain or None
    except Exception:
        return None


def get_reply_address(msg: Message) -> str:
    reply_to = msg.get("Reply-To")
    from_header = msg.get("From")
    return parseaddr(reply_to or from_header or "")[1].strip()


def should_ignore_sender(address: Optional[str]) -> bool:
    if not address:
        return True

    address_l = address.lower()
    return any(term in address_l for term in IGNORE_SENDERS)


def is_self_or_auto_message(msg: Message, from_email: Optional[str]) -> bool:
    if (
        not ALLOW_SELF_TEST
        and from_email
        and EMAIL_USER
        and from_email.lower() == EMAIL_USER.lower()
    ):
        return True

    x_guardian = str(msg.get("X-GUARDIAN-AI", "")).lower()
    if x_guardian:
        return True

    auto_submitted = str(msg.get("Auto-Submitted", "")).lower()
    if auto_submitted and auto_submitted != "no":
        return True

    return False


def html_to_text(html: str) -> str:
    if not html:
        return ""

    if BeautifulSoup is not None:
        return BeautifulSoup(html, "html.parser").get_text("\n", strip=True)

    html = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", html)
    html = re.sub(r"(?s)<[^>]+>", " ", html)
    html = re.sub(r"\s+", " ", html)
    return html.strip()


def get_part_payload(part: Message) -> bytes:
    try:
        payload = part.get_payload(decode=True)
        return payload or b""
    except Exception:
        return b""


def decode_text_payload(part: Message, payload: bytes) -> str:
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="ignore")
    except Exception:
        return payload.decode("utf-8", errors="ignore")


# ==========================================================
# EXTRAÇÃO DO E-MAIL
# ==========================================================


def extract_body(msg: Message) -> str:
    plain_texts: List[str] = []
    html_texts: List[str] = []

    if msg.is_multipart():
        parts = msg.walk()
    else:
        parts = [msg]

    for part in parts:
        content_type = part.get_content_type()
        disposition = str(part.get("Content-Disposition", "")).lower()

        if "attachment" in disposition:
            continue

        if content_type not in ("text/plain", "text/html"):
            continue

        payload = get_part_payload(part)
        if not payload:
            continue

        text = decode_text_payload(part, payload)
        if not text.strip():
            continue

        if content_type == "text/plain":
            plain_texts.append(text)
        else:
            html_texts.append(html_to_text(text))

    body = "\n\n".join(plain_texts or html_texts).strip()

    if len(body) > MAX_BODY_CHARS:
        body = (
            body[:MAX_BODY_CHARS] + "\n\n[Texto truncado pelo Guardian para análise.]"
        )

    return body


def is_pdf_part(part: Message) -> bool:
    filename = part.get_filename() or ""
    content_type = part.get_content_type()
    return content_type == "application/pdf" or filename.lower().endswith(".pdf")


def is_image_part(part: Message) -> bool:
    return part.get_content_type().startswith("image/")


def collect_email_data(msg: Message) -> Dict[str, Any]:
    body, links = message_content(msg)
    body = body[:MAX_BODY_CHARS]

    pdf_parts: List[Dict[str, Any]] = []
    image_parts: List[Dict[str, Any]] = []
    file_parts: List[Dict[str, Any]] = []

    if msg.is_multipart():
        parts = msg.walk()
    else:
        parts = [msg]

    for part in parts:
        payload = get_part_payload(part)
        if not payload:
            continue

        if len(payload) > MAX_ATTACHMENT_BYTES:
            continue

        content_type = part.get_content_type() or "application/octet-stream"
        filename = part.get_filename()

        if is_pdf_part(part):
            pdf_parts.append(
                {
                    "filename": safe_filename(filename, "arquivo.pdf"),
                    "content_type": content_type,
                    "payload": payload,
                    "size_bytes": len(payload),
                    "sha256": sha256_bytes(payload),
                }
            )

        elif is_image_part(part):
            extension = content_type.split("/", 1)[-1] if "/" in content_type else "img"
            image_parts.append(
                {
                    "filename": safe_filename(filename, f"imagem.{extension}"),
                    "content_type": content_type,
                    "payload": payload,
                    "size_bytes": len(payload),
                    "sha256": sha256_bytes(payload),
                }
            )

        else:
            disposition = str(part.get("Content-Disposition", "")).lower()
            if filename or "attachment" in disposition:
                generic_name = safe_filename(filename, "arquivo.bin")
                file_parts.append(
                    {
                        "filename": generic_name,
                        "content_type": content_type,
                        "payload": payload,
                        "size_bytes": len(payload),
                        "sha256": sha256_bytes(payload),
                    }
                )

    return {
        "body": body,
        "links": links,
        "pdf_parts": pdf_parts,
        "image_parts": image_parts,
        "file_parts": file_parts,
        "has_link": bool(links),
        "has_pdf": bool(pdf_parts),
        "has_image": bool(image_parts),
    }


# ==========================================================
# SALVAMENTO DAS EVIDÊNCIAS
# ==========================================================


def save_raw_email_file(raw_email: bytes, eid_str: str, message_id: str) -> str:
    os.makedirs(RAW_EMAIL_STORAGE_DIR, exist_ok=True)
    digest = sha256_bytes(raw_email)
    safe_mid = safe_filename(message_id, f"email_{eid_str}")
    filename = (
        f"{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}_{digest[:12]}_{safe_mid}.eml"
    )
    path = os.path.join(RAW_EMAIL_STORAGE_DIR, filename)

    with open(path, "wb") as f:
        f.write(raw_email)

    return path


def save_pdf_files(email_id: int, pdf_parts: Sequence[Dict[str, Any]]) -> List[str]:
    os.makedirs(PDF_STORAGE_DIR, exist_ok=True)
    saved_files: List[str] = []

    for pdf in pdf_parts:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        original_filename = safe_filename(pdf.get("filename"), "arquivo.pdf")
        digest = pdf.get("sha256") or sha256_bytes(pdf["payload"])
        filename = f"{email_id}_{timestamp}_{digest[:12]}_{original_filename}"
        file_path = os.path.join(PDF_STORAGE_DIR, filename)

        with open(file_path, "wb") as f:
            f.write(pdf["payload"])

        save_pdf(
            email_id=email_id,
            filename=original_filename,
            content_type=pdf.get("content_type") or "application/pdf",
            file_path=file_path,
            size_bytes=int(pdf.get("size_bytes") or len(pdf["payload"])),
            sha256=digest,
        )
        save_guardian_file(
            email_id=email_id,
            filename=original_filename,
            content_type=pdf.get("content_type") or "application/pdf",
            file_path=file_path,
            size_bytes=int(pdf.get("size_bytes") or len(pdf["payload"])),
            sha256=digest,
            extension="pdf",
            source="email_pdf",
        )

        saved_files.append(file_path)
        save_log(email_id, "INFO", f"PDF salvo em: {file_path}")

    return saved_files


def save_image_files(email_id: int, image_parts: Sequence[Dict[str, Any]]) -> List[str]:
    os.makedirs(IMAGE_STORAGE_DIR, exist_ok=True)
    saved_files: List[str] = []

    for image in image_parts:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        original_filename = safe_filename(image.get("filename"), "imagem")
        digest = image.get("sha256") or sha256_bytes(image["payload"])
        filename = f"{email_id}_{timestamp}_{digest[:12]}_{original_filename}"
        file_path = os.path.join(IMAGE_STORAGE_DIR, filename)

        with open(file_path, "wb") as f:
            f.write(image["payload"])

        save_guardian_image(
            email_id=email_id,
            filename=original_filename,
            content_type=image.get("content_type") or "image/*",
            file_path=file_path,
            size_bytes=int(image.get("size_bytes") or len(image["payload"])),
            sha256=digest,
        )
        extension = (
            original_filename.rsplit(".", 1)[-1].lower()
            if "." in original_filename
            else None
        )
        save_guardian_file(
            email_id=email_id,
            filename=original_filename,
            content_type=image.get("content_type") or "image/*",
            file_path=file_path,
            size_bytes=int(image.get("size_bytes") or len(image["payload"])),
            sha256=digest,
            extension=extension,
            source="email_image",
        )

        saved_files.append(file_path)
        save_log(email_id, "INFO", f"Imagem salva em: {file_path}")

    return saved_files


def save_other_attachment_files(
    email_id: int, file_parts: Sequence[Dict[str, Any]]
) -> List[str]:
    os.makedirs(FILE_STORAGE_DIR, exist_ok=True)
    saved_files: List[str] = []

    for item in file_parts:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        original_filename = safe_filename(item.get("filename"), "arquivo.bin")
        digest = item.get("sha256") or sha256_bytes(item["payload"])
        filename = f"{email_id}_{timestamp}_{digest[:12]}_{original_filename}"
        file_path = os.path.join(FILE_STORAGE_DIR, filename)

        with open(file_path, "wb") as f:
            f.write(item["payload"])

        extension = (
            original_filename.rsplit(".", 1)[-1].lower()
            if "." in original_filename
            else None
        )
        save_guardian_file(
            email_id=email_id,
            filename=original_filename,
            content_type=item.get("content_type") or "application/octet-stream",
            file_path=file_path,
            size_bytes=int(item.get("size_bytes") or len(item["payload"])),
            sha256=digest,
            extension=extension,
            source="email_attachment",
        )
        saved_files.append(file_path)
        save_log(email_id, "INFO", f"Arquivo salvo para análise: {file_path}")

    return saved_files


def save_links(email_id: int, links: Sequence[str]) -> None:
    for link in links:
        domain = extract_domain_from_url(link)
        try:
            save_guardian_link(email_id=email_id, url=link, domain=domain)
        except TypeError:
            # Compatibilidade com alguma versão antiga sem parâmetro nomeado.
            save_guardian_link(email_id, link, domain)
        save_log(email_id, "INFO", f"Link salvo: {link}")


# ==========================================================
# ANÁLISE + RESPOSTA
# ==========================================================


def build_error_email(
    to_email: str, subject: str, original_message_id: Optional[str] = None
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = EMAIL_USER or "guardian@example.com"
    msg["To"] = to_email
    msg["Subject"] = f"Guardian AI: não foi possível concluir a análise - {subject}"
    msg["Auto-Submitted"] = "auto-replied"
    msg["X-GUARDIAN-AI"] = "error"

    if original_message_id:
        msg["In-Reply-To"] = original_message_id
        msg["References"] = original_message_id

    msg.set_content(
        "GUARDIAN AI\n\n"
        "Recebemos seu e-mail, mas não foi possível concluir a análise automaticamente.\n"
        "Tente reenviar a mensagem ou verificar manualmente por canais oficiais.\n\n"
        "Esta é uma resposta automática."
    )
    return msg


def build_report_message(
    *,
    to_email: str,
    subject: str,
    original_message_id: Optional[str],
    report: Dict[str, Any],
) -> EmailMessage:
    if not EMAIL_USER:
        raise RuntimeError("EMAIL_USER não configurado.")

    return build_report_email_message(
        from_email=EMAIL_USER,
        to_email=to_email,
        original_subject=subject,
        original_message_id=original_message_id,
        report=report,
    )


def send_message_ssl(message: EmailMessage) -> None:
    print("Tentando SMTP SSL 465...")
    with smtplib.SMTP_SSL(SMTP_HOST, SMTP_SSL_PORT, timeout=60) as smtp:
        smtp.login(EMAIL_USER, EMAIL_PASS)
        smtp.send_message(message)


def send_message_tls(message: EmailMessage) -> None:
    print("Tentando SMTP STARTTLS 587...")
    with smtplib.SMTP(SMTP_HOST, SMTP_TLS_PORT, timeout=60) as smtp:
        smtp.ehlo()
        smtp.starttls()
        smtp.ehlo()
        smtp.login(EMAIL_USER, EMAIL_PASS)
        smtp.send_message(message)


def send_email_message(message: EmailMessage) -> None:
    print(f"Tentando enviar resposta para: {message.get('To')}")

    try:
        send_message_ssl(message)
        print("SMTP confirmou envio via SSL 465.")
        return
    except Exception:
        print("Falha no SSL 465:")
        traceback.print_exc()

    send_message_tls(message)
    print("SMTP confirmou envio via STARTTLS 587.")


def analyze_and_send_report(
    *,
    email_id: int,
    to_email: str,
    subject: str,
    original_message_id: Optional[str],
) -> Dict[str, Any]:
    report = analyze_email_by_id(
        email_id=email_id,
        save_result=True,
        public_base_url=PUBLIC_BASE_URL,
    )

    save_log(
        email_id,
        "INFO",
        f"Report gerado: {report.get('classification')} score={report.get('risk_score')} code={report.get('public_code')}",
    )

    if SEND_REPORT_EMAIL and to_email:
        message = build_report_message(
            to_email=to_email,
            subject=subject,
            original_message_id=original_message_id,
            report=report,
        )
        send_email_message(message)
        save_log(email_id, "INFO", "Relatório HTML enviado ao usuário.")
    else:
        save_log(
            email_id,
            "INFO",
            "Envio de relatório desativado por GUARDIAN_SEND_REPORT_EMAIL=0.",
        )

    return report


# ==========================================================
# PROCESSAMENTO IMAP
# ==========================================================


def process_email(
    mail: imaplib.IMAP4_SSL,
    eid: bytes,
    processed: Set[str],
    uidvalidity: str,
) -> None:
    eid_str = eid.decode(errors="ignore")

    if is_processed_uid(processed, uidvalidity, eid):
        return

    status, msg_data = mail.uid("fetch", eid, "(BODY.PEEK[])")
    if status != "OK" or not msg_data or not msg_data[0]:
        print(f"Erro ao buscar email ID {eid_str}")
        return

    raw_email = msg_data[0][1]
    if not isinstance(raw_email, (bytes, bytearray)):
        print(f"Conteúdo inválido no email ID {eid_str}")
        return

    msg = email.message_from_bytes(raw_email, policy=policy.default)

    subject = decode_subject(msg.get("Subject"))
    from_email = parseaddr(str(msg.get("From") or ""))[1].strip()
    reply_email = get_reply_address(msg)
    message_id = str(
        msg.get("Message-ID")
        or f"no-message-id-{EMAIL_HOST}-{EMAIL_USER}-{EMAIL_FOLDER}-{uidvalidity}-{eid_str}"
    )

    print("-" * 60)
    print("Novo email recebido")
    print(f"De: {from_email or '(sem remetente)'}")
    print(f"Assunto: {subject}")
    print(f"Message-ID: {message_id}")

    # Evita loop antes mesmo de analisar.
    if is_self_or_auto_message(msg, from_email):
        print("Email automático/do próprio Guardian ignorado.")
        mark_processed_uid(processed, uidvalidity, eid)
        if MARK_AS_SEEN_AFTER_PROCESSING:
            mail.uid("store", eid, "+FLAGS", "\\Seen")
        return

    existing_email_id = get_email_id_by_message_id(message_id)
    if existing_email_id and email_has_report(existing_email_id):
        print("E-mail já possui relatório salvo. Atualizando apenas correlação.")
        try:
            from campaign_engine import correlate_email

            data = collect_email_data(msg)
            register_submission(
                source="imap",
                source_key=processed_uid_key(uidvalidity, eid),
                message_id=message_id,
                sender=from_email,
                subject=subject,
                body=data["body"],
                links=data["links"],
                raw_sha256=sha256_bytes(bytes(raw_email)),
            )
            correlate_email(existing_email_id)
        except Exception:
            traceback.print_exc()
            return
        mark_processed_uid(processed, uidvalidity, eid)
        if MARK_AS_SEEN_AFTER_PROCESSING:
            mail.uid("store", eid, "+FLAGS", "\\Seen")
        return

    data = collect_email_data(msg)

    print(f"Links encontrados: {len(data['links'])}")
    print(f"PDFs encontrados: {len(data['pdf_parts'])}")
    print(f"Imagens encontradas: {len(data['image_parts'])}")
    print(f"Outros arquivos encontrados: {len(data['file_parts'])}")

    email_id: Optional[int] = None

    try:
        raw_path = save_raw_email_file(bytes(raw_email), eid_str, message_id)

        submission = register_submission(
            source="imap",
            source_key=processed_uid_key(uidvalidity, eid),
            message_id=message_id,
            sender=from_email,
            subject=subject,
            body=data["body"],
            links=data["links"],
            raw_sha256=sha256_bytes(bytes(raw_email)),
        )
        email_id = submission["email_id"]

        if not email_id:
            print("E-mail já existia no banco ou não pôde ser salvo.")
            mark_processed_uid(processed, uidvalidity, eid)
            return

        if save_email_headers is not None:
            try:
                save_email_headers(email_id, msg)
            except Exception:
                save_log(
                    email_id,
                    "WARNING",
                    "Não foi possível persistir os headers completos do e-mail.",
                )

        if publish_event is not None:
            try:
                publish_event(
                    "email_received",
                    {
                        "message": "Novo e-mail recebido pelo Guardian.",
                        "analysis_type": "email",
                    },
                    visibility="public",
                    email_id=email_id,
                )
            except Exception:
                pass

        save_log(email_id, "INFO", "Email recebido e salvo no banco.")
        save_log(email_id, "INFO", f"Raw .eml salvo em: {raw_path}")

        if data["links"]:
            save_links(email_id, data["links"])

        if data["pdf_parts"]:
            save_pdf_files(email_id, data["pdf_parts"])

        if data["image_parts"]:
            save_image_files(email_id, data["image_parts"])

        if data["file_parts"]:
            save_other_attachment_files(email_id, data["file_parts"])

        # Endereço de resposta afeta somente o envio, não a análise/correlação.
        if not reply_email or should_ignore_sender(reply_email):
            reply_email = ""
            save_log(
                email_id, "INFO", "Mensagem será analisada sem resposta automática."
            )

        analyze_and_send_report(
            email_id=email_id,
            to_email=reply_email,
            subject=subject,
            original_message_id=message_id,
        )

        mark_processed_uid(processed, uidvalidity, eid)

        if MARK_AS_SEEN_AFTER_PROCESSING:
            mail.uid("store", eid, "+FLAGS", "\\Seen")

        print("Análise concluída e resposta enviada pelo GUARDIAN.")

    except Exception:
        print("Erro ao processar/analisar/enviar resposta:")
        traceback.print_exc()

        if email_id:
            try:
                save_log(
                    email_id,
                    "ERROR",
                    "Erro ao processar/analisar/enviar resposta automática.",
                )
            except Exception:
                pass

        # Não marca como processado. Assim você pode corrigir o erro e tentar novamente.
        print("Email NÃO foi marcado como processado.")


def check_inbox() -> None:
    processed = load_processed()
    mail: Optional[imaplib.IMAP4_SSL] = None

    try:
        mail = imaplib.IMAP4_SSL(EMAIL_HOST, EMAIL_PORT, timeout=30)
        mail.login(EMAIL_USER, EMAIL_PASS)

        select_status, select_data = mail.select(EMAIL_FOLDER, readonly=False)
        if select_status != "OK":
            print(
                f"Erro ao selecionar a pasta IMAP {EMAIL_FOLDER!r}: "
                f"status={select_status} resposta={select_data!r}"
            )
            return

        uidvalidity = get_uidvalidity(mail, EMAIL_FOLDER)

        if IMAP_DEBUG:
            print(
                f"Pasta IMAP selecionada: {EMAIL_FOLDER!r} "
                f"resposta={select_data!r} UIDVALIDITY={uidvalidity}"
            )

        # UID é estável somente enquanto UIDVALIDITY permanecer igual.
        # ALL é intencional: mensagens podem já estar marcadas como lidas por outro
        # cliente. A deduplicação real é feita por processed_emails.json e Message-ID.
        search_criterion = (EMAIL_SEARCH or "ALL").strip() or "ALL"
        status, data = mail.uid("search", None, search_criterion)
        if status != "OK":
            print(
                f"Erro ao buscar emails via IMAP: criterio={search_criterion!r} "
                f"status={status} resposta={data!r}"
            )
            return

        all_email_ids = data[0].split() if data and data[0] else []

        # IMPORTANTE: nunca compare UID isoladamente. O mesmo número pode reaparecer
        # se a pasta for recriada/migrada. A chave persistida é UIDVALIDITY:UID.
        # Entradas antigas do processed_emails.json contendo apenas números são
        # deliberadamente ignoradas para evitar falso "já processado".
        pending_ids = [
            eid
            for eid in all_email_ids
            if not is_processed_uid(processed, uidvalidity, eid)
        ]

        if not pending_ids:
            if IMAP_DEBUG:
                print(
                    f"Nenhum email pendente. criterio={search_criterion} "
                    f"encontrados={len(all_email_ids)} processados={len(processed)} UIDVALIDITY={uidvalidity}"
                )
            else:
                print("Nenhum email pendente para análise.")
            return

        pending_ids = list(reversed(pending_ids))
        if EMAIL_PROCESS_LIMIT > 0:
            pending_ids = pending_ids[:EMAIL_PROCESS_LIMIT]

        print(
            f"{len(pending_ids)} email(s) pendente(s) para análise "
            f"(critério={search_criterion}, total na busca={len(all_email_ids)})."
        )

        for eid in pending_ids:
            process_email(mail, eid, processed, uidvalidity)

    except Exception:
        print("Erro geral ao verificar caixa de entrada:")
        traceback.print_exc()

    finally:
        if mail:
            try:
                mail.logout()
            except Exception:
                pass


# ==========================================================
# MAIN
# ==========================================================


def validate_config() -> bool:
    ok = True

    if not EMAIL_USER:
        print("Erro: EMAIL_USER/email_user não definido no .env.")
        ok = False

    if not EMAIL_PASS:
        print("Erro: EMAIL_PASS/pass_user não definido no .env.")
        ok = False

    return ok


def main() -> None:
    init_db()
    ensure_default_email_templates(overwrite=False)

    if not validate_config():
        return

    print("GUARDIAN Email Bot iniciado.")
    print(f"IMAP: {EMAIL_HOST}:{EMAIL_PORT} pasta={EMAIL_FOLDER} busca={EMAIL_SEARCH}")
    print(f"SMTP: {SMTP_HOST} SSL={SMTP_SSL_PORT} STARTTLS={SMTP_TLS_PORT}")
    print(f"Intervalo: {CHECK_INTERVAL}s")

    while True:
        print("Verificando caixa de entrada...")
        check_inbox()
        time.sleep(CHECK_INTERVAL)


if __name__ == "__main__":
    main()
