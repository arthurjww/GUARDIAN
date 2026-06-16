import imaplib
import smtplib
import email
import json
import os
import re
import time
import traceback
from datetime import datetime
from email.message import EmailMessage
from email.header import decode_header
from email.utils import parseaddr, make_msgid
from dotenv import load_dotenv

from modules.db import init_db, save_email, save_pdf, save_log

load_dotenv()

EMAIL_HOST = "imap.gmail.com"
EMAIL_PORT = 993

SMTP_HOST = "smtp.gmail.com"
SMTP_SSL_PORT = 465
SMTP_TLS_PORT = 587

EMAIL_USER = os.getenv("email_user")
EMAIL_PASS = os.getenv("pass_user")

PROCESSED_FILE = "processed_emails.json"
CHECK_INTERVAL = 1

PDF_STORAGE_DIR = "storage/pdfs"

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


def load_processed():
    if not os.path.exists(PROCESSED_FILE):
        return set()

    try:
        with open(PROCESSED_FILE, "r", encoding="utf-8") as f:
            return set(json.load(f))
    except Exception:
        return set()


def save_processed(processed):
    with open(PROCESSED_FILE, "w", encoding="utf-8") as f:
        json.dump(list(processed), f, indent=2)


def decode_subject(subject):
    if not subject:
        return "(sem assunto)"

    decoded = ""

    for text, charset in decode_header(subject):
        if isinstance(text, bytes):
            decoded += text.decode(charset or "utf-8", errors="ignore")
        else:
            decoded += str(text)

    return decoded.strip() or "(sem assunto)"


def safe_filename(filename):
    filename = filename or "arquivo.pdf"
    filename = filename.replace("/", "_").replace("\\", "_")
    filename = re.sub(r"[^a-zA-Z0-9_.-]", "_", filename)
    return filename


def get_reply_address(msg):
    reply_to = msg.get("Reply-To")
    from_header = msg.get("From")
    return parseaddr(reply_to or from_header)[1].strip()


def should_ignore_sender(address):
    address = address.lower()
    return any(term in address for term in IGNORE_SENDERS)


def extract_body(msg):
    texts = []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            disposition = str(part.get("Content-Disposition", "")).lower()

            if "attachment" in disposition:
                continue

            if content_type in ["text/plain", "text/html"]:
                payload = part.get_payload(decode=True)

                if payload:
                    charset = part.get_content_charset() or "utf-8"
                    texts.append(payload.decode(charset, errors="ignore"))
    else:
        payload = msg.get_payload(decode=True)

        if payload:
            charset = msg.get_content_charset() or "utf-8"
            texts.append(payload.decode(charset, errors="ignore"))

    return "\n".join(texts).strip()


def collect_email_data(msg):
    body = extract_body(msg)

    has_link = bool(URL_REGEX.search(body))
    has_pdf = False
    has_image = False
    pdf_parts = []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            filename = part.get_filename()
            payload = part.get_payload(decode=True)

            if content_type.startswith("image/"):
                has_image = True

            is_pdf = (
                content_type == "application/pdf"
                or (filename and filename.lower().endswith(".pdf"))
            )

            if is_pdf:
                has_pdf = True

                if payload:
                    pdf_parts.append({
                        "filename": safe_filename(filename),
                        "content_type": content_type,
                        "payload": payload,
                        "size_bytes": len(payload),
                    })

    return {
        "body": body,
        "has_link": has_link,
        "has_pdf": has_pdf,
        "has_image": has_image,
        "pdf_parts": pdf_parts,
    }


def save_pdf_files(email_id, pdf_parts):
    os.makedirs(PDF_STORAGE_DIR, exist_ok=True)

    saved_files = []

    for pdf in pdf_parts:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        filename = f"{email_id}_{timestamp}_{pdf['filename']}"
        file_path = os.path.join(PDF_STORAGE_DIR, filename)

        with open(file_path, "wb") as f:
            f.write(pdf["payload"])

        save_pdf(
            email_id=email_id,
            filename=pdf["filename"],
            content_type=pdf["content_type"],
            file_path=file_path,
            size_bytes=pdf["size_bytes"],
        )

        saved_files.append(file_path)

    return saved_files


def build_reply(to_email, subject, original_message_id=None):
    msg = EmailMessage()

    msg["From"] = EMAIL_USER
    msg["To"] = to_email
    msg["Subject"] = f"Re: {subject}"
    msg["Message-ID"] = make_msgid(domain=EMAIL_USER.split("@")[-1])
    msg["Auto-Submitted"] = "auto-replied"
    msg["X-GUARDIAN-AI"] = "received"

    if original_message_id:
        msg["In-Reply-To"] = original_message_id
        msg["References"] = original_message_id

    msg.set_content(
        "RECEBIDO POR GUARDIAN\n\n"
        "Seu email foi recebido e será analisado pelo sistema GUARDIAN AI.\n\n"
        "Esta é uma resposta automática."
    )

    return msg


def send_reply_ssl(to_email, subject, original_message_id=None):
    reply = build_reply(to_email, subject, original_message_id)

    print("Tentando SMTP SSL 465...")

    with smtplib.SMTP_SSL(SMTP_HOST, SMTP_SSL_PORT, timeout=60) as smtp:
        smtp.login(EMAIL_USER, EMAIL_PASS)
        smtp.send_message(reply)


def send_reply_tls(to_email, subject, original_message_id=None):
    reply = build_reply(to_email, subject, original_message_id)

    print("Tentando SMTP STARTTLS 587...")

    with smtplib.SMTP(SMTP_HOST, SMTP_TLS_PORT, timeout=60) as smtp:
        smtp.ehlo()
        smtp.starttls()
        smtp.ehlo()
        smtp.login(EMAIL_USER, EMAIL_PASS)
        smtp.send_message(reply)


def send_reply(to_email, subject, original_message_id=None):
    print(f"Tentando enviar resposta para: {to_email}")

    try:
        send_reply_ssl(to_email, subject, original_message_id)
        print("SMTP confirmou envio via SSL 465.")
        return
    except Exception:
        print("Falha no SSL 465:")
        traceback.print_exc()

    send_reply_tls(to_email, subject, original_message_id)
    print("SMTP confirmou envio via STARTTLS 587.")


def process_email(mail, eid, processed):
    eid_str = eid.decode()

    if eid_str in processed:
        return

    status, msg_data = mail.fetch(eid, "(BODY.PEEK[])")

    if status != "OK":
        print(f"Erro ao buscar email ID {eid_str}")
        return

    raw_email = msg_data[0][1]
    msg = email.message_from_bytes(raw_email)

    subject = decode_subject(msg.get("Subject"))
    from_email = get_reply_address(msg)
    message_id = msg.get("Message-ID") or f"no-message-id-{eid_str}"

    print("-" * 60)
    print("Novo email recebido")
    print(f"De: {from_email}")
    print(f"Assunto: {subject}")
    print(f"Message-ID: {message_id}")

    data = collect_email_data(msg)

    if data["has_link"]:
        print("link")

    if data["has_pdf"]:
        print("pdf")

    if data["has_image"]:
        print("imagem")

    email_id = save_email(
        message_id=message_id,
        sender=from_email,
        subject=subject,
        body=data["body"],
        has_pdf=data["has_pdf"],
        has_image=data["has_image"],
        has_link=data["has_link"],
    )

    save_log(email_id, "INFO", "Email recebido e salvo no banco.")

    if data["pdf_parts"]:
        saved_files = save_pdf_files(email_id, data["pdf_parts"])

        for path in saved_files:
            save_log(email_id, "INFO", f"PDF salvo em: {path}")

    if not from_email:
        save_log(email_id, "WARNING", "Email sem remetente válido.")
        processed.add(eid_str)
        save_processed(processed)
        return

    if from_email.lower() == EMAIL_USER.lower():
        save_log(email_id, "INFO", "Email enviado pelo próprio GUARDIAN ignorado.")
        processed.add(eid_str)
        save_processed(processed)
        return

    if should_ignore_sender(from_email):
        save_log(email_id, "INFO", f"Remetente automático ignorado: {from_email}")
        processed.add(eid_str)
        save_processed(processed)
        return

    try:
        send_reply(from_email, subject, message_id)

        save_log(email_id, "INFO", "Resposta automática enviada.")

        processed.add(eid_str)
        save_processed(processed)

        mail.store(eid, "+FLAGS", "\\Seen")

        print("Resposta enviada pelo GUARDIAN.")

    except Exception:
        save_log(email_id, "ERROR", "Erro ao enviar resposta automática.")
        print("Erro ao enviar resposta:")
        traceback.print_exc()
        print("Email NÃO foi marcado como processado.")


def check_inbox():
    processed = load_processed()
    mail = None

    try:
        mail = imaplib.IMAP4_SSL(EMAIL_HOST, EMAIL_PORT)
        mail.login(EMAIL_USER, EMAIL_PASS)
        mail.select("inbox")

        status, data = mail.search(None, "UNSEEN")

        if status != "OK":
            print("Erro ao buscar emails.")
            return

        email_ids = data[0].split()

        if not email_ids:
            print("Nenhum email novo.")

        for eid in email_ids:
            process_email(mail, eid, processed)

    except Exception:
        print("Erro geral ao verificar caixa de entrada:")
        traceback.print_exc()

    finally:
        if mail:
            try:
                mail.logout()
            except Exception:
                pass


def main():
    init_db()

    if not EMAIL_USER or not EMAIL_PASS:
        print("Erro: EMAIL_USER ou EMAIL_PASS não foram definidos.")
        return

    print("GUARDIAN Email Bot iniciado.")

    while True:
        print("Verificando caixa de entrada...")
        check_inbox()
        time.sleep(CHECK_INTERVAL)


if __name__ == "__main__":
    main()