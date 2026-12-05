import os
import json
import sqlite3
import hashlib
import secrets
from datetime import datetime

DB_PATH = os.getenv("GUARDIAN_DB_PATH", "guardian.db")


# ==========================================================
# BASE
# ==========================================================


def now():
    return datetime.now().isoformat(timespec="seconds")


def get_conn():
    db_path = os.path.abspath(os.getenv("GUARDIAN_DB_PATH", DB_PATH))
    os.makedirs(os.path.dirname(db_path), exist_ok=True)

    conn = sqlite3.connect(db_path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    # WAL reduz conflitos entre o site, o admin e a thread do IMAP.
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def json_dumps(value):
    return json.dumps(value or {}, ensure_ascii=False)


def rows_to_dicts(rows):
    return [dict(row) for row in rows]


def extract_domain(email_address):
    if not email_address or "@" not in str(email_address):
        return None

    return str(email_address).split("@")[-1].lower().strip()


# ==========================================================
# INIT DB
# ==========================================================


def init_db():
    conn = get_conn()
    cur = conn.cursor()

    # =========================
    # PRODUÇÃO / USUÁRIOS
    # =========================

    cur.execute("""
    CREATE TABLE IF NOT EXISTS guardian_emails (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        message_id TEXT UNIQUE,
        sender TEXT,
        sender_domain TEXT,
        subject TEXT,
        body TEXT,
        has_pdf INTEGER DEFAULT 0,
        has_image INTEGER DEFAULT 0,
        has_link INTEGER DEFAULT 0,
        received_at TEXT,
        processed_at TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS guardian_pdfs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email_id INTEGER,
        filename TEXT,
        content_type TEXT,
        file_path TEXT,
        sha256 TEXT,
        size_bytes INTEGER,
        created_at TEXT,
        FOREIGN KEY(email_id) REFERENCES guardian_emails(id) ON DELETE CASCADE
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS guardian_images (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email_id INTEGER,
        filename TEXT,
        content_type TEXT,
        file_path TEXT,
        sha256 TEXT,
        phash TEXT,
        dhash TEXT,
        size_bytes INTEGER,
        created_at TEXT,
        FOREIGN KEY(email_id) REFERENCES guardian_emails(id) ON DELETE CASCADE
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS guardian_links (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email_id INTEGER,
        url TEXT,
        domain TEXT,
        created_at TEXT,
        FOREIGN KEY(email_id) REFERENCES guardian_emails(id) ON DELETE CASCADE
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS guardian_files (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email_id INTEGER,
        filename TEXT,
        content_type TEXT,
        extension TEXT,
        file_path TEXT,
        sha256 TEXT,
        size_bytes INTEGER,
        source TEXT DEFAULT 'email_attachment',
        created_at TEXT,
        FOREIGN KEY(email_id) REFERENCES guardian_emails(id) ON DELETE CASCADE
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS guardian_analysis (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email_id INTEGER,
        risk_score REAL,
        confidence_score REAL,
        classification TEXT,
        evidence_json TEXT,
        created_at TEXT,
        FOREIGN KEY(email_id) REFERENCES guardian_emails(id) ON DELETE CASCADE
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS guardian_reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email_id INTEGER,
        public_code TEXT UNIQUE,
        title TEXT,
        summary TEXT,
        report_json TEXT,
        created_at TEXT,
        FOREIGN KEY(email_id) REFERENCES guardian_emails(id) ON DELETE CASCADE
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS guardian_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email_id INTEGER,
        level TEXT,
        message TEXT,
        created_at TEXT,
        FOREIGN KEY(email_id) REFERENCES guardian_emails(id) ON DELETE CASCADE
    )
    """)

    # =========================
    # TREINAMENTO
    # =========================

    cur.execute("""
    CREATE TABLE IF NOT EXISTS training_samples (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        label TEXT NOT NULL,
        source_type TEXT NOT NULL,
        source_name TEXT,
        notes TEXT,
        reviewed INTEGER DEFAULT 0,
        created_at TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS training_emails (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sample_id INTEGER,
        message_id TEXT,
        sender TEXT,
        sender_domain TEXT,
        subject TEXT,
        body TEXT,
        raw_path TEXT,
        has_pdf INTEGER DEFAULT 0,
        has_image INTEGER DEFAULT 0,
        has_link INTEGER DEFAULT 0,
        created_at TEXT,
        FOREIGN KEY(sample_id) REFERENCES training_samples(id) ON DELETE CASCADE
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS training_texts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sample_id INTEGER,
        text_type TEXT,
        text TEXT,
        language TEXT DEFAULT 'pt-BR',
        created_at TEXT,
        FOREIGN KEY(sample_id) REFERENCES training_samples(id) ON DELETE CASCADE
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS training_links (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sample_id INTEGER,
        url TEXT,
        final_url TEXT,
        domain TEXT,
        label TEXT,
        status_code INTEGER,
        created_at TEXT,
        FOREIGN KEY(sample_id) REFERENCES training_samples(id) ON DELETE CASCADE
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS training_domains (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sample_id INTEGER,
        domain TEXT,
        label TEXT,
        is_verified INTEGER DEFAULT 0,
        source TEXT,
        created_at TEXT,
        FOREIGN KEY(sample_id) REFERENCES training_samples(id) ON DELETE CASCADE
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS training_pdfs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sample_id INTEGER,
        filename TEXT,
        content_type TEXT,
        file_path TEXT,
        sha256 TEXT,
        extracted_text TEXT,
        size_bytes INTEGER,
        created_at TEXT,
        FOREIGN KEY(sample_id) REFERENCES training_samples(id) ON DELETE CASCADE
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS training_images (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sample_id INTEGER,
        filename TEXT,
        content_type TEXT,
        file_path TEXT,
        sha256 TEXT,
        phash TEXT,
        dhash TEXT,
        size_bytes INTEGER,
        label TEXT,
        created_at TEXT,
        FOREIGN KEY(sample_id) REFERENCES training_samples(id) ON DELETE CASCADE
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS training_website_scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sample_id INTEGER,
        start_url TEXT,
        domain TEXT,
        total_pages INTEGER DEFAULT 0,
        label TEXT,
        created_at TEXT,
        FOREIGN KEY(sample_id) REFERENCES training_samples(id) ON DELETE CASCADE
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS training_website_pages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER,
        url TEXT,
        final_url TEXT,
        status_code INTEGER,
        title TEXT,
        server TEXT,
        content_type TEXT,
        headers_json TEXT,
        links_json TEXT,
        ssl_json TEXT,
        favicon_json TEXT,
        assets_json TEXT,
        error TEXT,
        created_at TEXT,
        FOREIGN KEY(scan_id) REFERENCES training_website_scans(id) ON DELETE CASCADE
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS training_website_directories (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER,
        path TEXT,
        created_at TEXT,
        FOREIGN KEY(scan_id) REFERENCES training_website_scans(id) ON DELETE CASCADE
    )
    """)

    # =========================
    # REPUTAÇÃO COMPARTILHADA
    # =========================

    cur.execute("""
    CREATE TABLE IF NOT EXISTS reputation_domains (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        domain TEXT UNIQUE,
        label TEXT,
        risk_score REAL,
        confidence REAL,
        source TEXT,
        notes TEXT,
        created_at TEXT,
        updated_at TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS reputation_urls (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url TEXT UNIQUE,
        domain TEXT,
        label TEXT,
        risk_score REAL,
        confidence REAL,
        source TEXT,
        notes TEXT,
        created_at TEXT,
        updated_at TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS reputation_emails (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE,
        domain TEXT,
        label TEXT,
        risk_score REAL,
        confidence REAL,
        spf_required INTEGER DEFAULT 1,
        dkim_required INTEGER DEFAULT 1,
        dmarc_required INTEGER DEFAULT 1,
        source TEXT,
        notes TEXT,
        created_at TEXT,
        updated_at TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS reputation_image_hashes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sha256 TEXT UNIQUE,
        phash TEXT,
        dhash TEXT,
        label TEXT,
        risk_score REAL,
        confidence REAL,
        source TEXT,
        description TEXT,
        created_at TEXT,
        updated_at TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS reputation_file_hashes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sha256 TEXT UNIQUE,
        file_type TEXT,
        label TEXT,
        risk_score REAL,
        confidence REAL,
        source TEXT,
        description TEXT,
        created_at TEXT,
        updated_at TEXT
    )
    """)

    # =========================
    # ADMIN
    # =========================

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
        created_at TEXT,
        FOREIGN KEY(scan_id) REFERENCES training_website_scans(id) ON DELETE CASCADE
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS admin_api_tokens (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        token_hash TEXT UNIQUE,
        token_preview TEXT,
        is_active INTEGER DEFAULT 1,
        created_at TEXT,
        last_used_at TEXT
    )
    """)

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

    cur.execute("""
    CREATE TABLE IF NOT EXISTS admin_jobs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        job_type TEXT,
        status TEXT DEFAULT 'pending',
        title TEXT,
        payload_json TEXT,
        result_json TEXT,
        error TEXT,
        created_at TEXT,
        started_at TEXT,
        finished_at TEXT
    )
    """)

    # =========================
    # CRAWLER ANTIGO / COMPATIBILIDADE
    # =========================

    init_website_tables(cur)

    # =========================
    # ÍNDICES
    # =========================

    create_indexes(cur)

    conn.commit()
    conn.close()


def init_website_tables(cur=None):
    close_conn = False

    if cur is None:
        conn = get_conn()
        cur = conn.cursor()
        close_conn = True

    cur.execute("""
    CREATE TABLE IF NOT EXISTS website_scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email_id INTEGER,
        start_url TEXT,
        domain TEXT,
        total_pages INTEGER,
        created_at TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS website_pages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER,
        url TEXT,
        final_url TEXT,
        status_code INTEGER,
        title TEXT,
        server TEXT,
        content_type TEXT,
        headers_json TEXT,
        links_json TEXT,
        ssl_json TEXT,
        favicon_json TEXT,
        error TEXT,
        created_at TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS website_directories (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER,
        path TEXT,
        created_at TEXT
    )
    """)

    if close_conn:
        conn.commit()
        conn.close()


def create_indexes(cur):
    indexes = [
        "CREATE INDEX IF NOT EXISTS idx_guardian_emails_sender_domain ON guardian_emails(sender_domain)",
        "CREATE INDEX IF NOT EXISTS idx_guardian_emails_received_at ON guardian_emails(received_at)",
        "CREATE INDEX IF NOT EXISTS idx_guardian_pdfs_email_id ON guardian_pdfs(email_id)",
        "CREATE INDEX IF NOT EXISTS idx_guardian_images_email_id ON guardian_images(email_id)",
        "CREATE INDEX IF NOT EXISTS idx_guardian_links_email_id ON guardian_links(email_id)",
        "CREATE INDEX IF NOT EXISTS idx_guardian_links_domain ON guardian_links(domain)",
        "CREATE INDEX IF NOT EXISTS idx_guardian_files_email_id ON guardian_files(email_id)",
        "CREATE INDEX IF NOT EXISTS idx_guardian_files_sha256 ON guardian_files(sha256)",
        "CREATE INDEX IF NOT EXISTS idx_training_samples_label ON training_samples(label)",
        "CREATE INDEX IF NOT EXISTS idx_training_samples_source_type ON training_samples(source_type)",
        "CREATE INDEX IF NOT EXISTS idx_training_samples_created_at ON training_samples(created_at)",
        "CREATE INDEX IF NOT EXISTS idx_training_texts_sample_id ON training_texts(sample_id)",
        "CREATE INDEX IF NOT EXISTS idx_training_links_sample_id ON training_links(sample_id)",
        "CREATE INDEX IF NOT EXISTS idx_training_links_domain ON training_links(domain)",
        "CREATE INDEX IF NOT EXISTS idx_training_domains_domain ON training_domains(domain)",
        "CREATE INDEX IF NOT EXISTS idx_training_pdfs_sha256 ON training_pdfs(sha256)",
        "CREATE INDEX IF NOT EXISTS idx_training_images_sha256 ON training_images(sha256)",
        "CREATE INDEX IF NOT EXISTS idx_training_website_scans_domain ON training_website_scans(domain)",
        "CREATE INDEX IF NOT EXISTS idx_training_website_pages_scan_id ON training_website_pages(scan_id)",
        "CREATE INDEX IF NOT EXISTS idx_reputation_domains_label ON reputation_domains(label)",
        "CREATE INDEX IF NOT EXISTS idx_reputation_urls_domain ON reputation_urls(domain)",
        "CREATE INDEX IF NOT EXISTS idx_reputation_emails_domain ON reputation_emails(domain)",
        "CREATE INDEX IF NOT EXISTS idx_reputation_image_hashes_label ON reputation_image_hashes(label)",
        "CREATE INDEX IF NOT EXISTS idx_reputation_file_hashes_label ON reputation_file_hashes(label)",
        "CREATE INDEX IF NOT EXISTS idx_admin_logs_level ON admin_activity_logs(level)",
        "CREATE INDEX IF NOT EXISTS idx_admin_logs_created_at ON admin_activity_logs(created_at)",
        "CREATE INDEX IF NOT EXISTS idx_admin_assets_scan_id ON admin_crawler_assets(scan_id)",
        "CREATE INDEX IF NOT EXISTS idx_admin_assets_type ON admin_crawler_assets(asset_type)",
        "CREATE INDEX IF NOT EXISTS idx_admin_documents_uploaded_at ON admin_documents(uploaded_at)",
        "CREATE INDEX IF NOT EXISTS idx_admin_av_imports_created ON admin_antivirus_imports(created_at)",
        "CREATE INDEX IF NOT EXISTS idx_admin_av_imports_type ON admin_antivirus_imports(asset_type, status)",
        "CREATE INDEX IF NOT EXISTS idx_admin_av_tests_created ON admin_antivirus_tests(created_at)",
        "CREATE INDEX IF NOT EXISTS idx_admin_jobs_status ON admin_jobs(status)",
        "CREATE INDEX IF NOT EXISTS idx_admin_jobs_type ON admin_jobs(job_type)",
    ]

    for sql in indexes:
        cur.execute(sql)


# ==========================================================
# PRODUÇÃO / COMPATIBILIDADE COM IMAP
# ==========================================================


def get_email_id_by_message_id(message_id):
    if not message_id:
        return None

    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "SELECT id FROM guardian_emails WHERE message_id = ? LIMIT 1", (message_id,)
    )
    row = cur.fetchone()
    conn.close()
    return row["id"] if row else None


def email_has_report(email_id):
    if not email_id:
        return False

    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "SELECT 1 FROM guardian_reports WHERE email_id = ? LIMIT 1", (email_id,)
    )
    row = cur.fetchone()
    conn.close()
    return bool(row)


def save_email(message_id, sender, subject, body, has_pdf, has_image, has_link):
    conn = get_conn()
    cur = conn.cursor()

    message_id = message_id or "guardian-generated-" + secrets.token_hex(24)
    created = now()
    sender_domain = extract_domain(sender)

    cur.execute(
        """
    INSERT OR IGNORE INTO guardian_emails (
        message_id, sender, sender_domain, subject, body,
        has_pdf, has_image, has_link,
        received_at, processed_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """,
        (
            message_id,
            sender,
            sender_domain,
            subject,
            body,
            int(bool(has_pdf)),
            int(bool(has_image)),
            int(bool(has_link)),
            created,
            created,
        ),
    )

    conn.commit()

    cur.execute("SELECT id FROM guardian_emails WHERE message_id = ?", (message_id,))
    row = cur.fetchone()

    conn.close()
    return row["id"] if row else None


def save_pdf(email_id, filename, content_type, file_path, size_bytes, sha256=None):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    INSERT INTO guardian_pdfs (
        email_id, filename, content_type,
        file_path, sha256, size_bytes, created_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?)
    """,
        (
            email_id,
            filename,
            content_type,
            file_path,
            sha256,
            size_bytes,
            now(),
        ),
    )

    conn.commit()
    row_id = cur.lastrowid
    conn.close()

    return row_id


def save_guardian_file(
    email_id,
    filename,
    content_type,
    file_path,
    size_bytes,
    sha256=None,
    extension=None,
    source="email_attachment",
):
    conn = get_conn()
    cur = conn.cursor()

    if not extension and filename and "." in str(filename):
        extension = str(filename).rsplit(".", 1)[-1].lower()

    cur.execute(
        """
    INSERT INTO guardian_files (
        email_id, filename, content_type, extension,
        file_path, sha256, size_bytes, source, created_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """,
        (
            email_id,
            filename,
            content_type,
            extension,
            file_path,
            sha256,
            size_bytes,
            source,
            now(),
        ),
    )

    conn.commit()
    row_id = cur.lastrowid
    conn.close()
    return row_id


def save_log(email_id, level, message):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    INSERT INTO guardian_logs (
        email_id, level, message, created_at
    )
    VALUES (?, ?, ?, ?)
    """,
        (
            email_id,
            level,
            message,
            now(),
        ),
    )

    conn.commit()
    row_id = cur.lastrowid
    conn.close()

    return row_id


def save_guardian_link(email_id, url, domain=None):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    INSERT INTO guardian_links (
        email_id, url, domain, created_at
    )
    VALUES (?, ?, ?, ?)
    """,
        (
            email_id,
            url,
            domain,
            now(),
        ),
    )

    conn.commit()
    row_id = cur.lastrowid
    conn.close()

    return row_id


def save_guardian_image(
    email_id,
    filename,
    content_type,
    file_path,
    size_bytes,
    sha256=None,
    phash=None,
    dhash=None,
):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    INSERT INTO guardian_images (
        email_id, filename, content_type, file_path,
        sha256, phash, dhash, size_bytes, created_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """,
        (
            email_id,
            filename,
            content_type,
            file_path,
            sha256,
            phash,
            dhash,
            size_bytes,
            now(),
        ),
    )

    conn.commit()
    row_id = cur.lastrowid
    conn.close()

    return row_id


def save_guardian_analysis(
    email_id,
    risk_score,
    confidence_score,
    classification,
    evidence=None,
):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    INSERT INTO guardian_analysis (
        email_id, risk_score, confidence_score,
        classification, evidence_json, created_at
    )
    VALUES (?, ?, ?, ?, ?, ?)
    """,
        (
            email_id,
            risk_score,
            confidence_score,
            classification,
            json_dumps(evidence),
            now(),
        ),
    )

    conn.commit()
    row_id = cur.lastrowid
    conn.close()

    return row_id


def save_guardian_report(
    email_id,
    public_code,
    title,
    summary,
    report=None,
):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    INSERT INTO guardian_reports (
        email_id, public_code, title, summary, report_json, created_at
    )
    VALUES (?, ?, ?, ?, ?, ?)
    """,
        (
            email_id,
            public_code,
            title,
            summary,
            json_dumps(report),
            now(),
        ),
    )

    conn.commit()
    row_id = cur.lastrowid
    conn.close()

    return row_id


# ==========================================================
# TREINAMENTO
# ==========================================================


def create_training_sample(
    label, source_type, source_name=None, notes=None, reviewed=0
):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    INSERT INTO training_samples (
        label, source_type, source_name, notes, reviewed, created_at
    )
    VALUES (?, ?, ?, ?, ?, ?)
    """,
        (
            label,
            source_type,
            source_name,
            notes,
            int(bool(reviewed)),
            now(),
        ),
    )

    conn.commit()
    sample_id = cur.lastrowid
    conn.close()

    return sample_id


def save_training_email(
    sample_id,
    message_id=None,
    sender=None,
    subject=None,
    body=None,
    raw_path=None,
    has_pdf=False,
    has_image=False,
    has_link=False,
):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    INSERT INTO training_emails (
        sample_id, message_id, sender, sender_domain,
        subject, body, raw_path,
        has_pdf, has_image, has_link, created_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """,
        (
            sample_id,
            message_id,
            sender,
            extract_domain(sender),
            subject,
            body,
            raw_path,
            int(bool(has_pdf)),
            int(bool(has_image)),
            int(bool(has_link)),
            now(),
        ),
    )

    conn.commit()
    row_id = cur.lastrowid
    conn.close()

    return row_id


def save_training_text(sample_id, text, text_type="email_body", language="pt-BR"):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    INSERT INTO training_texts (
        sample_id, text_type, text, language, created_at
    )
    VALUES (?, ?, ?, ?, ?)
    """,
        (
            sample_id,
            text_type,
            text,
            language,
            now(),
        ),
    )

    conn.commit()
    row_id = cur.lastrowid
    conn.close()

    return row_id


def save_training_link(
    sample_id, url, domain=None, label=None, final_url=None, status_code=None
):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    INSERT INTO training_links (
        sample_id, url, final_url, domain, label, status_code, created_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?)
    """,
        (
            sample_id,
            url,
            final_url,
            domain,
            label,
            status_code,
            now(),
        ),
    )

    conn.commit()
    row_id = cur.lastrowid
    conn.close()

    return row_id


def update_training_link_result(row_id, final_url=None, status_code=None):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    UPDATE training_links
    SET final_url = ?, status_code = ?
    WHERE id = ?
    """,
        (
            final_url,
            status_code,
            row_id,
        ),
    )

    conn.commit()
    conn.close()


def save_training_domain(sample_id, domain, label=None, is_verified=0, source=None):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    INSERT INTO training_domains (
        sample_id, domain, label, is_verified, source, created_at
    )
    VALUES (?, ?, ?, ?, ?, ?)
    """,
        (
            sample_id,
            domain,
            label,
            int(bool(is_verified)),
            source,
            now(),
        ),
    )

    conn.commit()
    row_id = cur.lastrowid
    conn.close()

    return row_id


def save_training_pdf(
    sample_id,
    filename,
    content_type,
    file_path,
    size_bytes,
    sha256=None,
    extracted_text=None,
):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    INSERT INTO training_pdfs (
        sample_id, filename, content_type,
        file_path, sha256, extracted_text,
        size_bytes, created_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """,
        (
            sample_id,
            filename,
            content_type,
            file_path,
            sha256,
            extracted_text,
            size_bytes,
            now(),
        ),
    )

    conn.commit()
    row_id = cur.lastrowid
    conn.close()

    return row_id


def save_training_image(
    sample_id,
    filename,
    content_type,
    file_path,
    size_bytes,
    sha256=None,
    phash=None,
    dhash=None,
    label=None,
):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    INSERT INTO training_images (
        sample_id, filename, content_type,
        file_path, sha256, phash, dhash,
        size_bytes, label, created_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """,
        (
            sample_id,
            filename,
            content_type,
            file_path,
            sha256,
            phash,
            dhash,
            size_bytes,
            label,
            now(),
        ),
    )

    conn.commit()
    row_id = cur.lastrowid
    conn.close()

    return row_id


def save_training_website_scan(sample_id, start_url, domain, label=None):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    INSERT INTO training_website_scans (
        sample_id, start_url, domain, total_pages, label, created_at
    )
    VALUES (?, ?, ?, ?, ?, ?)
    """,
        (
            sample_id,
            start_url,
            domain,
            0,
            label,
            now(),
        ),
    )

    conn.commit()
    scan_id = cur.lastrowid
    conn.close()

    return scan_id


def update_training_website_scan_total(scan_id, total_pages):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    UPDATE training_website_scans
    SET total_pages = ?
    WHERE id = ?
    """,
        (
            total_pages,
            scan_id,
        ),
    )

    conn.commit()
    conn.close()


def save_training_website_page(scan_id, page):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    INSERT INTO training_website_pages (
        scan_id, url, final_url, status_code, title,
        server, content_type, headers_json, links_json,
        ssl_json, favicon_json, assets_json, error, created_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """,
        (
            scan_id,
            page.get("url"),
            page.get("final_url"),
            page.get("status_code"),
            page.get("title"),
            page.get("server"),
            page.get("content_type"),
            json_dumps(page.get("headers", {})),
            json.dumps(page.get("links", []), ensure_ascii=False),
            json_dumps(page.get("ssl", {})),
            json_dumps(page.get("favicon", {})),
            json_dumps(page.get("assets", {})),
            page.get("error"),
            now(),
        ),
    )

    conn.commit()
    row_id = cur.lastrowid
    conn.close()

    return row_id


def save_training_website_directory(scan_id, path):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    INSERT INTO training_website_directories (
        scan_id, path, created_at
    )
    VALUES (?, ?, ?)
    """,
        (
            scan_id,
            path,
            now(),
        ),
    )

    conn.commit()
    row_id = cur.lastrowid
    conn.close()

    return row_id


# ==========================================================
# ADMIN
# ==========================================================


def save_admin_activity_log(level, message, context=None):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    INSERT INTO admin_activity_logs (
        level, message, context_json, created_at
    )
    VALUES (?, ?, ?, ?)
    """,
        (
            level,
            message,
            json_dumps(context),
            now(),
        ),
    )

    conn.commit()
    row_id = cur.lastrowid
    conn.close()

    return row_id


def save_crawler_asset(scan_id, page_url, asset_type, url, domain=None):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    INSERT INTO admin_crawler_assets (
        scan_id, page_url, asset_type, url, domain, created_at
    )
    VALUES (?, ?, ?, ?, ?, ?)
    """,
        (
            scan_id,
            page_url,
            asset_type,
            url,
            domain,
            now(),
        ),
    )

    conn.commit()
    row_id = cur.lastrowid
    conn.close()

    return row_id


def create_admin_job(job_type, title=None, payload=None):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    INSERT INTO admin_jobs (
        job_type, status, title, payload_json, created_at
    )
    VALUES (?, ?, ?, ?, ?)
    """,
        (
            job_type,
            "pending",
            title,
            json_dumps(payload),
            now(),
        ),
    )

    conn.commit()
    row_id = cur.lastrowid
    conn.close()

    return row_id


def update_admin_job(
    job_id, status=None, result=None, error=None, started_at=None, finished_at=None
):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    UPDATE admin_jobs
    SET
        status = COALESCE(?, status),
        result_json = COALESCE(?, result_json),
        error = COALESCE(?, error),
        started_at = COALESCE(?, started_at),
        finished_at = COALESCE(?, finished_at)
    WHERE id = ?
    """,
        (
            status,
            json_dumps(result) if result is not None else None,
            error,
            started_at,
            finished_at,
            job_id,
        ),
    )

    conn.commit()
    conn.close()


def create_api_token(name):
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    token_preview = token[:8] + "..." + token[-6:]

    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    INSERT INTO admin_api_tokens (
        name, token_hash, token_preview, is_active, created_at
    )
    VALUES (?, ?, ?, ?, ?)
    """,
        (
            name,
            token_hash,
            token_preview,
            1,
            now(),
        ),
    )

    conn.commit()
    token_id = cur.lastrowid
    conn.close()

    return {
        "id": token_id,
        "token": token,
        "preview": token_preview,
    }


def set_api_token_active(token_id, is_active):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
    UPDATE admin_api_tokens
    SET is_active = ?
    WHERE id = ?
    """,
        (
            int(bool(is_active)),
            token_id,
        ),
    )

    conn.commit()
    conn.close()


# ==========================================================
# REPUTAÇÃO
# ==========================================================


def upsert_reputation_domain(
    domain, label, risk_score=None, confidence=None, source=None, notes=None
):
    conn = get_conn()
    cur = conn.cursor()
    created = now()

    cur.execute(
        """
    INSERT INTO reputation_domains (
        domain, label, risk_score, confidence,
        source, notes, created_at, updated_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(domain) DO UPDATE SET
        label = excluded.label,
        risk_score = excluded.risk_score,
        confidence = excluded.confidence,
        source = excluded.source,
        notes = excluded.notes,
        updated_at = excluded.updated_at
    """,
        (
            domain,
            label,
            risk_score,
            confidence,
            source,
            notes,
            created,
            created,
        ),
    )

    conn.commit()
    conn.close()


def upsert_reputation_url(
    url, domain, label, risk_score=None, confidence=None, source=None, notes=None
):
    conn = get_conn()
    cur = conn.cursor()
    created = now()

    cur.execute(
        """
    INSERT INTO reputation_urls (
        url, domain, label, risk_score, confidence,
        source, notes, created_at, updated_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(url) DO UPDATE SET
        domain = excluded.domain,
        label = excluded.label,
        risk_score = excluded.risk_score,
        confidence = excluded.confidence,
        source = excluded.source,
        notes = excluded.notes,
        updated_at = excluded.updated_at
    """,
        (
            url,
            domain,
            label,
            risk_score,
            confidence,
            source,
            notes,
            created,
            created,
        ),
    )

    conn.commit()
    conn.close()


def upsert_reputation_email(
    email_address,
    label,
    risk_score=None,
    confidence=None,
    spf_required=1,
    dkim_required=1,
    dmarc_required=1,
    source=None,
    notes=None,
):
    conn = get_conn()
    cur = conn.cursor()
    created = now()
    domain = extract_domain(email_address)

    cur.execute(
        """
    INSERT INTO reputation_emails (
        email, domain, label, risk_score, confidence,
        spf_required, dkim_required, dmarc_required,
        source, notes, created_at, updated_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(email) DO UPDATE SET
        domain = excluded.domain,
        label = excluded.label,
        risk_score = excluded.risk_score,
        confidence = excluded.confidence,
        spf_required = excluded.spf_required,
        dkim_required = excluded.dkim_required,
        dmarc_required = excluded.dmarc_required,
        source = excluded.source,
        notes = excluded.notes,
        updated_at = excluded.updated_at
    """,
        (
            email_address,
            domain,
            label,
            risk_score,
            confidence,
            int(bool(spf_required)),
            int(bool(dkim_required)),
            int(bool(dmarc_required)),
            source,
            notes,
            created,
            created,
        ),
    )

    conn.commit()
    conn.close()


def upsert_reputation_image_hash(
    sha256,
    label,
    phash=None,
    dhash=None,
    risk_score=None,
    confidence=None,
    source=None,
    description=None,
):
    conn = get_conn()
    cur = conn.cursor()
    created = now()

    cur.execute(
        """
    INSERT INTO reputation_image_hashes (
        sha256, phash, dhash, label, risk_score,
        confidence, source, description, created_at, updated_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(sha256) DO UPDATE SET
        phash = excluded.phash,
        dhash = excluded.dhash,
        label = excluded.label,
        risk_score = excluded.risk_score,
        confidence = excluded.confidence,
        source = excluded.source,
        description = excluded.description,
        updated_at = excluded.updated_at
    """,
        (
            sha256,
            phash,
            dhash,
            label,
            risk_score,
            confidence,
            source,
            description,
            created,
            created,
        ),
    )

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

    cur.execute(
        """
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
    """,
        (
            sha256,
            file_type,
            label,
            risk_score,
            confidence,
            source,
            description,
            created,
            created,
        ),
    )

    conn.commit()
    conn.close()


# ==========================================================
# LISTAGENS / ADMIN QUERIES
# ==========================================================

ALLOWED_COUNT_TABLES = {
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
    "admin_jobs",
    "admin_documents",
    "admin_antivirus_imports",
    "admin_antivirus_tests",
    "website_scans",
    "website_pages",
    "website_directories",
}


def count_table(table):
    if table not in ALLOWED_COUNT_TABLES:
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
    rows = rows_to_dicts(cur.fetchall())

    conn.close()
    return rows


def fetch_one(sql, params=()):
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(sql, params)
    row = cur.fetchone()

    conn.close()
    return dict(row) if row else None


def get_admin_stats():
    return {
        "guardian_emails": count_table("guardian_emails"),
        "training_emails": count_table("training_emails"),
        "training_samples": count_table("training_samples"),
        "training_texts": count_table("training_texts"),
        "training_links": count_table("training_links"),
        "training_domains": count_table("training_domains"),
        "training_pdfs": count_table("training_pdfs"),
        "training_images": count_table("training_images"),
        "training_website_scans": count_table("training_website_scans"),
        "training_website_pages": count_table("training_website_pages"),
        "admin_crawler_assets": count_table("admin_crawler_assets"),
        "reputation_domains": count_table("reputation_domains"),
        "reputation_urls": count_table("reputation_urls"),
        "reputation_file_hashes": count_table("reputation_file_hashes"),
        "reputation_image_hashes": count_table("reputation_image_hashes"),
        "guardian_reports": count_table("guardian_reports"),
        "guardian_analysis": count_table("guardian_analysis"),
        "admin_activity_logs": count_table("admin_activity_logs"),
        "admin_jobs": count_table("admin_jobs"),
        "admin_documents": count_table("admin_documents"),
        "admin_antivirus_imports": count_table("admin_antivirus_imports"),
        "admin_antivirus_tests": count_table("admin_antivirus_tests"),
    }


def list_training_samples(limit=100):
    return fetch_all(
        """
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
    """,
        (limit,),
    )


def list_training_emails(limit=100):
    return fetch_all(
        """
    SELECT
        id,
        sample_id,
        message_id,
        sender,
        sender_domain,
        subject,
        has_pdf,
        has_image,
        has_link,
        created_at
    FROM training_emails
    ORDER BY id DESC
    LIMIT ?
    """,
        (limit,),
    )


def list_training_links(limit=100):
    return fetch_all(
        """
    SELECT
        id,
        sample_id,
        url,
        final_url,
        domain,
        label,
        status_code,
        created_at
    FROM training_links
    ORDER BY id DESC
    LIMIT ?
    """,
        (limit,),
    )


def list_training_website_scans(limit=100):
    return fetch_all(
        """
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
    """,
        (limit,),
    )


def list_training_website_pages(scan_id, limit=200):
    return fetch_all(
        """
    SELECT
        id,
        scan_id,
        url,
        final_url,
        status_code,
        title,
        server,
        content_type,
        error,
        created_at
    FROM training_website_pages
    WHERE scan_id = ?
    ORDER BY id ASC
    LIMIT ?
    """,
        (scan_id, limit),
    )


def list_crawler_assets(scan_id=None, limit=200):
    if scan_id:
        return fetch_all(
            """
        SELECT
            id,
            scan_id,
            page_url,
            asset_type,
            url,
            domain,
            created_at
        FROM admin_crawler_assets
        WHERE scan_id = ?
        ORDER BY id DESC
        LIMIT ?
        """,
            (scan_id, limit),
        )

    return fetch_all(
        """
    SELECT
        id,
        scan_id,
        page_url,
        asset_type,
        url,
        domain,
        created_at
    FROM admin_crawler_assets
    ORDER BY id DESC
    LIMIT ?
    """,
        (limit,),
    )


def list_reputation_domains(limit=100):
    return fetch_all(
        """
    SELECT
        id,
        domain,
        label,
        risk_score,
        confidence,
        source,
        notes,
        updated_at
    FROM reputation_domains
    ORDER BY id DESC
    LIMIT ?
    """,
        (limit,),
    )


def list_reputation_urls(limit=100):
    return fetch_all(
        """
    SELECT
        id,
        url,
        domain,
        label,
        risk_score,
        confidence,
        source,
        notes,
        updated_at
    FROM reputation_urls
    ORDER BY id DESC
    LIMIT ?
    """,
        (limit,),
    )


def list_reputation_file_hashes(limit=100):
    return fetch_all(
        """
    SELECT
        id,
        sha256,
        file_type,
        label,
        risk_score,
        confidence,
        source,
        description,
        updated_at
    FROM reputation_file_hashes
    ORDER BY id DESC
    LIMIT ?
    """,
        (limit,),
    )


def list_reputation_image_hashes(limit=100):
    return fetch_all(
        """
    SELECT
        id,
        sha256,
        phash,
        dhash,
        label,
        risk_score,
        confidence,
        source,
        description,
        updated_at
    FROM reputation_image_hashes
    ORDER BY id DESC
    LIMIT ?
    """,
        (limit,),
    )


def list_admin_activity_logs(limit=100):
    return fetch_all(
        """
    SELECT
        id,
        level,
        message,
        context_json,
        created_at
    FROM admin_activity_logs
    ORDER BY id DESC
    LIMIT ?
    """,
        (limit,),
    )


def list_admin_jobs(limit=100):
    return fetch_all(
        """
    SELECT
        id,
        job_type,
        status,
        title,
        payload_json,
        result_json,
        error,
        created_at,
        started_at,
        finished_at
    FROM admin_jobs
    ORDER BY id DESC
    LIMIT ?
    """,
        (limit,),
    )


def list_guardian_reports(limit=100):
    return fetch_all(
        """
    SELECT
        id,
        email_id,
        public_code,
        title,
        summary,
        created_at
    FROM guardian_reports
    ORDER BY id DESC
    LIMIT ?
    """,
        (limit,),
    )


def list_guardian_analysis(limit=100):
    return fetch_all(
        """
    SELECT
        id,
        email_id,
        risk_score,
        confidence_score,
        classification,
        created_at
    FROM guardian_analysis
    ORDER BY id DESC
    LIMIT ?
    """,
        (limit,),
    )


def list_campaign_domains(limit=100):
    return fetch_all(
        """
    SELECT
        domain,
        COUNT(*) AS total,
        SUM(CASE WHEN label = 'scam' THEN 1 ELSE 0 END) AS scam_total,
        SUM(CASE WHEN label = 'legitimate' THEN 1 ELSE 0 END) AS legitimate_total,
        SUM(CASE WHEN label = 'unknown' THEN 1 ELSE 0 END) AS unknown_total,
        MAX(created_at) AS last_seen
    FROM training_links
    WHERE domain IS NOT NULL
      AND TRIM(domain) != ''
    GROUP BY domain
    ORDER BY total DESC, last_seen DESC
    LIMIT ?
    """,
        (limit,),
    )


# ==========================================================
# DATASETS PARA TREINAMENTO
# ==========================================================


def get_training_text_dataset():
    return fetch_all("""
    SELECT
        ts.id AS sample_id,
        ts.label,
        tt.text_type,
        tt.text,
        tt.language
    FROM training_texts tt
    JOIN training_samples ts ON ts.id = tt.sample_id
    WHERE tt.text IS NOT NULL
      AND TRIM(tt.text) != ''
    ORDER BY ts.id DESC
    """)


def get_training_link_dataset():
    return fetch_all("""
    SELECT
        ts.id AS sample_id,
        ts.label AS sample_label,
        tl.url,
        tl.final_url,
        tl.domain,
        tl.label AS link_label,
        tl.status_code
    FROM training_links tl
    JOIN training_samples ts ON ts.id = tl.sample_id
    ORDER BY ts.id DESC
    """)


def get_training_domain_dataset():
    return fetch_all("""
    SELECT
        ts.id AS sample_id,
        ts.label AS sample_label,
        td.domain,
        td.label AS domain_label,
        td.is_verified,
        td.source
    FROM training_domains td
    JOIN training_samples ts ON ts.id = td.sample_id
    ORDER BY ts.id DESC
    """)


def get_training_pdf_dataset():
    return fetch_all("""
    SELECT
        ts.id AS sample_id,
        ts.label AS sample_label,
        tp.filename,
        tp.file_path,
        tp.sha256,
        tp.extracted_text,
        tp.size_bytes
    FROM training_pdfs tp
    JOIN training_samples ts ON ts.id = tp.sample_id
    ORDER BY ts.id DESC
    """)


def get_training_image_dataset():
    return fetch_all("""
    SELECT
        ts.id AS sample_id,
        ts.label AS sample_label,
        ti.filename,
        ti.file_path,
        ti.sha256,
        ti.phash,
        ti.dhash,
        ti.size_bytes,
        ti.label AS image_label
    FROM training_images ti
    JOIN training_samples ts ON ts.id = ti.sample_id
    ORDER BY ts.id DESC
    """)


# ==========================================================
# MAIN
# ==========================================================

if __name__ == "__main__":
    init_db()
    print("Banco GUARDIAN inicializado com sucesso.")
