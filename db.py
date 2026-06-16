import sqlite3
from datetime import datetime

DB_PATH = "guardian.db"


def get_conn():
    return sqlite3.connect(DB_PATH)


def init_db():
    conn = get_conn()
    cur = conn.cursor()
    init_website_tables()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS emails (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        message_id TEXT UNIQUE,
        sender TEXT,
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
    CREATE TABLE IF NOT EXISTS pdfs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email_id INTEGER,
        filename TEXT,
        content_type TEXT,
        file_path TEXT,
        size_bytes INTEGER,
        created_at TEXT,
        FOREIGN KEY(email_id) REFERENCES emails(id)
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email_id INTEGER,
        level TEXT,
        message TEXT,
        created_at TEXT,
        FOREIGN KEY(email_id) REFERENCES emails(id)
    )
    """)

    conn.commit()
    conn.close()

def init_website_tables():
    conn = get_conn()
    cur = conn.cursor()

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

    conn.commit()
    conn.close()
def save_email(message_id, sender, subject, body, has_pdf, has_image, has_link):
    conn = get_conn()
    cur = conn.cursor()

    now = datetime.now().isoformat(timespec="seconds")

    cur.execute("""
    INSERT OR IGNORE INTO emails (
        message_id, sender, subject, body,
        has_pdf, has_image, has_link,
        received_at, processed_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        message_id,
        sender,
        subject,
        body,
        int(has_pdf),
        int(has_image),
        int(has_link),
        now,
        now,
    ))

    conn.commit()

    cur.execute("SELECT id FROM emails WHERE message_id = ?", (message_id,))
    row = cur.fetchone()

    conn.close()

    return row[0] if row else None


def save_pdf(email_id, filename, content_type, file_path, size_bytes):
    conn = get_conn()
    cur = conn.cursor()

    now = datetime.now().isoformat(timespec="seconds")

    cur.execute("""
    INSERT INTO pdfs (
        email_id, filename, content_type,
        file_path, size_bytes, created_at
    )
    VALUES (?, ?, ?, ?, ?, ?)
    """, (
        email_id,
        filename,
        content_type,
        file_path,
        size_bytes,
        now,
    ))

    conn.commit()
    conn.close()


def save_log(email_id, level, message):
    conn = get_conn()
    cur = conn.cursor()

    now = datetime.now().isoformat(timespec="seconds")

    cur.execute("""
    INSERT INTO logs (
        email_id, level, message, created_at
    )
    VALUES (?, ?, ?, ?)
    """, (
        email_id,
        level,
        message,
        now,
    ))

    conn.commit()
    conn.close()