"""Entrada comum de mensagens. Submissões são distintas de mensagens únicas."""

from __future__ import annotations
import hashlib
import json
import os
import re
import uuid
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse
from guardian_db_extensions import get_conn, init_intelligence_tables, now_iso

URL_RE = re.compile(r'https?://[^\s<>"\']+|www\.[^\s<>"\']+', re.I)


def extract_urls(text):
    found = []
    for value in URL_RE.findall(text or ""):
        value = value.rstrip(".,);]}>\"'")
        if value.lower().startswith("www."):
            value = "https://" + value
        if value not in found:
            found.append(value)
    return found


class EmailHTML(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text, self.links, self.hidden = [], [], 0

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style"}:
            self.hidden += 1
        if self.hidden:
            return
        for key, value in attrs:
            if (
                key.lower() == "href"
                and value
                and urlparse(value).scheme.lower() in {"http", "https"}
            ):
                self.links.append(value)
        if tag in {"br", "p", "div", "li"}:
            self.text.append("\n")

    def handle_endtag(self, tag):
        if tag in {"script", "style"} and self.hidden:
            self.hidden -= 1

    def handle_data(self, data):
        if not self.hidden:
            self.text.append(data)


def message_content(msg):
    plain, html, links = [], [], []
    for part in msg.walk():
        if (
            part.get_content_disposition() == "attachment"
            or part.get_content_type() not in {"text/plain", "text/html"}
        ):
            continue
        payload = part.get_payload(decode=True) or b""
        try:
            value = payload.decode(
                part.get_content_charset() or "utf-8", errors="replace"
            )
        except LookupError:
            value = payload.decode("utf-8", errors="replace")
        if part.get_content_type() == "text/html":
            parser = EmailHTML()
            parser.feed(value)
            visible = "".join(parser.text)
            html.append(visible)
            links.extend(parser.links)
            links.extend(extract_urls(visible))
        else:
            plain.append(value)
            links.extend(extract_urls(value))
    return "\n\n".join(plain or html).strip(), list(dict.fromkeys(links))


def parse_eml(path, attachment_root):
    raw = Path(path).read_bytes()
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    if not any(
        msg.get(k) for k in ("From", "Subject", "Date", "Message-ID", "Content-Type")
    ):
        raise ValueError("O arquivo não contém cabeçalhos reconhecíveis de e-mail")
    body, links = message_content(msg)
    limit = int(os.getenv("GUARDIAN_MAX_BODY_CHARS", "50000"))
    limitations = []
    if len(body) > limit:
        body = body[:limit]
        limitations.append("Corpo truncado no limite configurado")
    root = Path(attachment_root) / uuid.uuid4().hex
    pdfs, images, files = [], [], []
    max_bytes = int(os.getenv("GUARDIAN_MAX_ATTACHMENT_BYTES", str(25 * 1024 * 1024)))
    max_count = int(os.getenv("GUARDIAN_MAX_ATTACHMENTS", "50"))
    total, count = 0, 0
    for part in msg.walk():
        if part.is_multipart():
            continue
        mime = part.get_content_type()
        if (
            not part.get_filename()
            and part.get_content_disposition() != "attachment"
            and not mime.startswith("image/")
        ):
            continue
        data = part.get_payload(decode=True) or b""
        total += len(data)
        count += 1
        if total > max_bytes or count > max_count:
            limitations.append("Anexos excederam os limites de extração")
            break
        name = Path(str(part.get_filename() or "anexo.bin").replace("\\", "/")).name
        name = re.sub(r"[^\w. -]", "_", name)[:120] or "anexo.bin"
        root.mkdir(parents=True, exist_ok=True)
        target = root / f"{count}_{name}"
        target.write_bytes(data)
        item = {
            "filename": name,
            "file_path": str(target),
            "content_type": mime,
            "size_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        files.append(item)
        if mime == "application/pdf" or name.lower().endswith(".pdf"):
            pdfs.append(item)
        elif mime.startswith("image/"):
            images.append(item)
    return {
        "msg": msg,
        "raw_sha256": hashlib.sha256(raw).hexdigest(),
        "sender": parseaddr(str(msg.get("From") or ""))[1],
        "subject": str(msg.get("Subject") or ""),
        "body": body,
        "links": links,
        "pdfs": pdfs,
        "images": images,
        "files": files,
        "limitations": list(dict.fromkeys(limitations)),
    }


def register_submission(
    *,
    source,
    sender="",
    subject="",
    body="",
    links=None,
    message_id=None,
    raw_sha256=None,
    source_key=None,
):
    """Serialize identity lookup + insert. Same upload adds an occurrence, not a campaign member."""
    init_intelligence_tables()
    content = json.dumps(
        [sender or "", subject or "", body or "", sorted(set(links or []))],
        ensure_ascii=False,
    )
    canonical = hashlib.sha256(content.encode()).hexdigest()
    identity = (
        ("message:" + message_id.strip())
        if message_id and message_id.strip()
        else ("raw:" + raw_sha256 if raw_sha256 else "content:" + canonical)
    )
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT email_id FROM guardian_message_identities WHERE identity_key=?",
            (identity,),
        ).fetchone()
        if not row and message_id:
            row = conn.execute(
                "SELECT id FROM guardian_emails WHERE message_id=?",
                (message_id.strip(),),
            ).fetchone()
        if row:
            email_id = int(row[0])
            duplicate = True
        else:
            key = (
                message_id.strip()
                if message_id
                else "guardian-" + hashlib.sha256(identity.encode()).hexdigest()
            )
            domain = (
                parseaddr(sender or "")[1].rsplit("@", 1)[-1]
                if "@" in (sender or "")
                else None
            )
            cur = conn.execute(
                """INSERT INTO guardian_emails
                (message_id,sender,sender_domain,subject,body,has_pdf,has_image,has_link,received_at,processed_at)
                VALUES (?,?,?,?,?,0,0,?,?,?)""",
                (
                    key,
                    sender,
                    domain,
                    subject,
                    body,
                    int(bool(links)),
                    now_iso(),
                    now_iso(),
                ),
            )
            email_id = cur.lastrowid
            duplicate = False
        conn.execute(
            "INSERT OR IGNORE INTO guardian_message_identities(identity_key,email_id,created_at) VALUES (?,?,?)",
            (identity, email_id, now_iso()),
        )
        conn.execute(
            """INSERT OR IGNORE INTO guardian_submissions
            (email_id,source,source_key,raw_sha256,created_at) VALUES (?,?,?,?,?)""",
            (email_id, source, source_key or str(uuid.uuid4()), raw_sha256, now_iso()),
        )
        for url in dict.fromkeys(links or []):
            if not conn.execute(
                "SELECT 1 FROM guardian_links WHERE email_id=? AND url=?",
                (email_id, url),
            ).fetchone():
                conn.execute(
                    "INSERT INTO guardian_links(email_id,url,domain,created_at) VALUES (?,?,?,?)",
                    (email_id, url, urlparse(url).hostname, now_iso()),
                )
        total = conn.execute(
            "SELECT COUNT(*) FROM guardian_submissions WHERE email_id=?", (email_id,)
        ).fetchone()[0]
        conn.commit()
    return {
        "email_id": email_id,
        "duplicate": duplicate,
        "submissions_total": total,
        "unique_messages": 1,
    }


def persist_attachments(email_id, parsed):
    from db import save_pdf, save_guardian_image, save_guardian_file

    for key, table, saver in [
        ("pdfs", "guardian_pdfs", save_pdf),
        ("images", "guardian_images", save_guardian_image),
        ("files", "guardian_files", save_guardian_file),
    ]:
        for item in parsed[key]:
            with get_conn() as conn:
                exists = conn.execute(
                    f"SELECT 1 FROM {table} WHERE email_id=? AND sha256=?",
                    (email_id, item["sha256"]),
                ).fetchone()
            if not exists:
                saver(email_id=email_id, **item)
    with get_conn() as conn:
        conn.execute(
            "UPDATE guardian_emails SET has_pdf=?,has_image=? WHERE id=?",
            (bool(parsed["pdfs"]), bool(parsed["images"]), email_id),
        )
        conn.commit()
