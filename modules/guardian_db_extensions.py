from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime
from typing import Any, Iterable, Optional

DB_PATH = os.getenv("GUARDIAN_DB_PATH", "guardian.db")


def now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def get_conn() -> sqlite3.Connection:
    path = os.path.abspath(os.getenv("GUARDIAN_DB_PATH", DB_PATH))
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_intelligence_tables() -> None:
    with get_conn() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS guardian_message_identities (
                identity_key TEXT PRIMARY KEY,
                email_id INTEGER NOT NULL REFERENCES guardian_emails(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS guardian_submissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email_id INTEGER NOT NULL REFERENCES guardian_emails(id) ON DELETE CASCADE,
                source TEXT NOT NULL, source_key TEXT NOT NULL, raw_sha256 TEXT,
                created_at TEXT NOT NULL, UNIQUE(source, source_key)
            );
            CREATE INDEX IF NOT EXISTS idx_submissions_email ON guardian_submissions(email_id);
            CREATE TABLE IF NOT EXISTS guardian_email_headers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email_id INTEGER NOT NULL UNIQUE,
                from_header TEXT,
                reply_to TEXT,
                return_path TEXT,
                message_id TEXT,
                authentication_results TEXT,
                received_json TEXT,
                all_headers_json TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY(email_id) REFERENCES guardian_emails(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS guardian_analysis_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                public_code TEXT,
                source_type TEXT NOT NULL,
                source_id INTEGER,
                email_id INTEGER,
                status TEXT NOT NULL DEFAULT 'completed',
                risk_score REAL,
                confidence_score REAL,
                classification TEXT,
                started_at TEXT,
                finished_at TEXT,
                duration_ms REAL,
                model_version TEXT,
                score_explanation_json TEXT,
                error TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS guardian_analysis_steps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                analysis_run_id INTEGER NOT NULL,
                step TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'completed',
                started_at TEXT,
                finished_at TEXT,
                duration_ms REAL,
                details_json TEXT,
                FOREIGN KEY(analysis_run_id) REFERENCES guardian_analysis_runs(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS guardian_email_fingerprints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email_id INTEGER NOT NULL UNIQUE,
                subject_norm TEXT,
                body_norm TEXT,
                sender_domain TEXT,
                domains_json TEXT,
                file_hashes_json TEXT,
                brand TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY(email_id) REFERENCES guardian_emails(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS guardian_campaigns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                public_code TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'candidate',
                target_brand TEXT,
                risk_score REAL DEFAULT 0,
                emails_total INTEGER DEFAULT 0,
                first_seen_at TEXT,
                last_seen_at TEXT,
                summary TEXT,
                indicators_json TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS guardian_campaign_members (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                campaign_id INTEGER NOT NULL,
                email_id INTEGER NOT NULL,
                similarity_score REAL,
                matched_features_json TEXT,
                created_at TEXT NOT NULL,
                UNIQUE(campaign_id, email_id),
                FOREIGN KEY(campaign_id) REFERENCES guardian_campaigns(id) ON DELETE CASCADE,
                FOREIGN KEY(email_id) REFERENCES guardian_emails(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS guardian_realtime_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                visibility TEXT NOT NULL DEFAULT 'admin',
                analysis_run_id INTEGER,
                email_id INTEGER,
                payload_json TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS known_brands (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                brand TEXT NOT NULL,
                official_domain TEXT NOT NULL UNIQUE,
                aliases_json TEXT,
                country TEXT DEFAULT 'BR',
                is_active INTEGER DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_analysis_runs_created ON guardian_analysis_runs(created_at);
            CREATE INDEX IF NOT EXISTS idx_analysis_runs_email ON guardian_analysis_runs(email_id);
            CREATE INDEX IF NOT EXISTS idx_analysis_steps_run ON guardian_analysis_steps(analysis_run_id);
            CREATE INDEX IF NOT EXISTS idx_campaigns_status ON guardian_campaigns(status);
            CREATE INDEX IF NOT EXISTS idx_campaigns_last_seen ON guardian_campaigns(last_seen_at);
            CREATE INDEX IF NOT EXISTS idx_campaign_members_email ON guardian_campaign_members(email_id);
            CREATE INDEX IF NOT EXISTS idx_realtime_created ON guardian_realtime_events(created_at);
            CREATE INDEX IF NOT EXISTS idx_realtime_visibility ON guardian_realtime_events(visibility);
            """)

        defaults = [
            ("Nubank", "nubank.com.br", ["nu bank"]),
            ("Itaú", "itau.com.br", ["itau", "itaú"]),
            ("Bradesco", "bradesco.com.br", []),
            ("Santander", "santander.com.br", []),
            ("Caixa", "caixa.gov.br", ["caixa economica", "caixa econômica"]),
            ("Banco do Brasil", "bb.com.br", ["banco do brasil"]),
            ("Mercado Livre", "mercadolivre.com.br", ["mercado livre"]),
            ("Correios", "correios.com.br", []),
            ("Gov.br", "gov.br", ["govbr"]),
            ("Google", "google.com", []),
            ("Microsoft", "microsoft.com", []),
            ("Apple", "apple.com", []),
            ("PayPal", "paypal.com", []),
        ]
        for brand, domain, aliases in defaults:
            conn.execute(
                """
                INSERT OR IGNORE INTO known_brands
                (brand, official_domain, aliases_json, country, is_active, created_at)
                VALUES (?, ?, ?, 'BR', 1, ?)
                """,
                (brand, domain, json.dumps(aliases, ensure_ascii=False), now_iso()),
            )
        conn.commit()


def rows(sql: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
    init_intelligence_tables()
    with get_conn() as conn:
        return [dict(row) for row in conn.execute(sql, tuple(params)).fetchall()]


def row(sql: str, params: Iterable[Any] = ()) -> Optional[dict[str, Any]]:
    init_intelligence_tables()
    with get_conn() as conn:
        value = conn.execute(sql, tuple(params)).fetchone()
        return dict(value) if value else None
