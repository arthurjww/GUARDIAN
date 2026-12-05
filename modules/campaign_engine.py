"""Campanhas por número de submissões, preservando mensagens únicas separadamente.

Compatível com o pacote Guardian anterior. Para atualizar o histórico:
    python campaign_engine.py --rebuild
Não executa modelos, não acessa links e não envia respostas por e-mail.
"""

from __future__ import annotations
import json
import logging
import os
import re
import argparse
import secrets
from collections import Counter
from difflib import SequenceMatcher
from guardian_db_extensions import get_conn, init_intelligence_tables, now_iso

logger = logging.getLogger(__name__)
MIN_EMAILS = max(2, int(os.getenv("GUARDIAN_CAMPAIGN_MIN_EMAILS", "5")))
SIMILARITY_THRESHOLD = float(os.getenv("GUARDIAN_CAMPAIGN_SIMILARITY", ".80"))
COMPARE_LIMIT = max(
    MIN_EMAILS, int(os.getenv("GUARDIAN_CAMPAIGN_COMPARE_LIMIT", "250"))
)


def _norm(text, limit=12000):
    text = re.sub(r"https?://\S+", " URL ", (text or "").lower())
    text = re.sub(r"\b\d{4,}\b", " N ", text)
    return re.sub(r"\s+", " ", text).strip()[:limit]


def _jaccard(a, b):
    a, b = set(a), set(b)
    return len(a & b) / len(a | b) if a or b else 0.0


def similarity(a, b):
    body_a, body_b = a.get("body_norm") or "", b.get("body_norm") or ""
    subject_a, subject_b = a.get("subject_norm") or "", b.get("subject_norm") or ""
    body = (
        SequenceMatcher(None, body_a, body_b, autojunk=False).ratio()
        if min(len(body_a), len(body_b)) >= 20
        else 0.0
    )
    subject = (
        SequenceMatcher(None, subject_a, subject_b, autojunk=False).ratio()
        if subject_a and subject_b
        else 0.0
    )
    domains = _jaccard(a.get("domains", []), b.get("domains", []))
    files = _jaccard(a.get("file_hashes", []), b.get("file_hashes", []))
    brand = float(bool(a.get("brand") and a.get("brand") == b.get("brand")))
    total = body * 0.50 + subject * 0.20 + domains * 0.13 + files * 0.12 + brand * 0.05
    if body > 0.97 and (subject > 0.90 or not subject_a or not subject_b):
        total = max(total, 0.90)
    # A common logo/attachment alone is insufficient to correlate unrelated messages.
    if files == 1.0 and body >= 0.65:
        total = max(total, 0.86)
    return round(total, 4), dict(
        body=round(body, 4),
        subject=round(subject, 4),
        domains=domains,
        files=files,
        brand=brand,
    )


def _fingerprint(conn, email_id, analysis):
    email = conn.execute(
        "SELECT * FROM guardian_emails WHERE id=?", (email_id,)
    ).fetchone()
    if not email:
        raise ValueError("Mensagem não encontrada")
    email = dict(email)
    domains = [
        r[0]
        for r in conn.execute(
            "SELECT domain FROM guardian_links WHERE email_id=? AND domain IS NOT NULL",
            (email_id,),
        )
    ]
    hashes = []
    for table in ("guardian_files", "guardian_pdfs"):
        if conn.execute(
            "SELECT 1 FROM sqlite_master WHERE name=? AND type='table'", (table,)
        ).fetchone():
            hashes.extend(
                r[0]
                for r in conn.execute(
                    f"SELECT sha256 FROM {table} WHERE email_id=? AND sha256 IS NOT NULL",
                    (email_id,),
                )
            )
    return dict(
        email_id=email_id,
        subject_norm=_norm(email.get("subject"), 500),
        body_norm=_norm(email.get("body")),
        sender_domain=email.get("sender_domain"),
        domains=sorted(set(domains)),
        file_hashes=sorted(set(hashes)),
        brand=((analysis or {}).get("typosquatting") or {}).get("primary_brand"),
    )


def _occurrences(conn, email_id):
    """Ausência de registro de submissão em dados antigos equivale a uma ocorrência."""
    row = conn.execute(
        "SELECT COUNT(*) AS total, MIN(created_at) AS first_seen, MAX(created_at) AS last_seen "
        "FROM guardian_submissions WHERE email_id=?", (email_id,)
    ).fetchone()
    return {"total": max(1, int(row["total"])),
            "first_seen": row["first_seen"], "last_seen": row["last_seen"]}


def _refresh(conn, campaign_id):
    members = [dict(r) for r in conn.execute(
        """SELECT e.id,e.subject,e.received_at,
        (SELECT risk_score FROM guardian_analysis WHERE email_id=e.id ORDER BY id DESC LIMIT 1) AS risk
        FROM guardian_campaign_members m JOIN guardian_emails e ON e.id=m.email_id
        WHERE m.campaign_id=?""", (campaign_id,)
    )]
    submissions_total = 0
    dates = []
    for member in members:
        occurrences = _occurrences(conn, member["id"])
        submissions_total += occurrences["total"]
        dates.extend(d for d in (occurrences["first_seen"], occurrences["last_seen"], member["received_at"]) if d)
    risks = [float(m["risk"]) for m in members if m["risk"] is not None]
    avg = round(sum(risks) / len(risks), 2) if risks else 0.0
    row = conn.execute("SELECT indicators_json FROM guardian_campaigns WHERE id=?", (campaign_id,)).fetchone()
    try:
        indicators = json.loads(row[0] or "{}")
        if not isinstance(indicators, dict):
            indicators = {}
    except (ValueError, TypeError):
        indicators = {}
    indicators.update(count_basis="submissions", submissions_total=submissions_total,
                      unique_emails_total=len(members), minimum_submissions=MIN_EMAILS)
    conn.execute(
        """UPDATE guardian_campaigns SET name=?,status=?,risk_score=?,emails_total=?,
        first_seen_at=?,last_seen_at=?,summary=?,indicators_json=?,updated_at=? WHERE id=?""",
        ("Mensagens semelhantes", "active" if submissions_total >= MIN_EMAILS else "candidate",
         avg, submissions_total, min(dates) if dates else now_iso(), max(dates) if dates else now_iso(),
         "Agrupamento por submissões de mensagens iguais ou semelhantes; a repetição não confirma fraude.",
         json.dumps(indicators, ensure_ascii=False), now_iso(), campaign_id)
    )
    campaign = dict(conn.execute("SELECT * FROM guardian_campaigns WHERE id=?", (campaign_id,)).fetchone())
    campaign.update(submissions_total=submissions_total, unique_emails_total=len(members), count_basis="submissions")
    return campaign


def _public(campaign):
    keys = (
        "public_code",
        "name",
        "status",
        "target_brand",
        "risk_score",
        "emails_total",
        "first_seen_at",
        "last_seen_at",
        "summary",
    )
    result = {k: campaign.get(k) for k in keys}
    result["classification_basis"] = "similarity_not_fraud_confirmation"
    try:
        indicators = json.loads(campaign.get("indicators_json") or "{}")
        if not isinstance(indicators, dict):
            indicators = {}
    except (ValueError, TypeError):
        indicators = {}
    result["count_basis"] = indicators.get("count_basis", "unique_messages_legacy")
    result["submissions_total"] = indicators.get("submissions_total", campaign.get("emails_total", 0))
    result["unique_emails_total"] = indicators.get("unique_emails_total", campaign.get("emails_total", 0))
    return result


def correlate_email(email_id, analysis=None):
    init_intelligence_tables()
    activated = False
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        fp = _fingerprint(conn, email_id, analysis)
        conn.execute(
            """INSERT INTO guardian_email_fingerprints
            (email_id,subject_norm,body_norm,sender_domain,domains_json,file_hashes_json,brand,created_at)
            VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(email_id) DO UPDATE SET
            subject_norm=excluded.subject_norm,body_norm=excluded.body_norm,sender_domain=excluded.sender_domain,
            domains_json=excluded.domains_json,file_hashes_json=excluded.file_hashes_json,brand=excluded.brand""",
            (
                email_id,
                fp["subject_norm"],
                fp["body_norm"],
                fp["sender_domain"],
                json.dumps(fp["domains"]),
                json.dumps(fp["file_hashes"]),
                fp["brand"],
                now_iso(),
            ),
        )
        candidates = []
        for row in conn.execute(
            "SELECT * FROM guardian_email_fingerprints WHERE email_id!=? ORDER BY id DESC LIMIT ?",
            (email_id, COMPARE_LIMIT),
        ):
            other = dict(row)
            other["domains"] = json.loads(other.get("domains_json") or "[]")
            other["file_hashes"] = json.loads(other.get("file_hashes_json") or "[]")
            score, features = similarity(fp, other)
            if score >= SIMILARITY_THRESHOLD:
                candidates.append((other["email_id"], score, features))
        candidates.sort(key=lambda x: x[1], reverse=True)
        current = conn.execute(
            "SELECT c.* FROM guardian_campaigns c JOIN guardian_campaign_members m ON m.campaign_id=c.id WHERE m.email_id=? ORDER BY c.id LIMIT 1",
            (email_id,),
        ).fetchone()
        if not current:
            for other_id, _, _ in candidates:
                current = conn.execute(
                    "SELECT c.* FROM guardian_campaigns c JOIN guardian_campaign_members m ON m.campaign_id=c.id WHERE m.email_id=? ORDER BY c.id LIMIT 1",
                    (other_id,),
                ).fetchone()
                if current:
                    break
        own_submissions = _occurrences(conn, email_id)["total"]
        if not current and not candidates and own_submissions < 2:
            conn.commit()
            if analysis is not None:
                analysis["campaign_diagnostics"] = {
                    "status": "no_match",
                    "candidates": 0,
                    "minimum": MIN_EMAILS,
                    "threshold": SIMILARITY_THRESHOLD,
                    "count_basis": "submissions",
                    "submissions_total": own_submissions,
                }
            return None
        previous_status = current["status"] if current else None
        previous_total = int(current["emails_total"] or 0) if current else 0
        if current:
            campaign_id = current["id"]
        else:
            campaign_id = conn.execute(
                """INSERT INTO guardian_campaigns
                (public_code,name,status,target_brand,summary,indicators_json,created_at,updated_at)
                VALUES (?,?,'candidate',?,?,?,?,?)""",
                (
                    secrets.token_urlsafe(12),
                    "Mensagens semelhantes",
                    fp["brand"],
                    "Agrupamento por similaridade; a repetição não confirma fraude.",
                    json.dumps({"threshold": SIMILARITY_THRESHOLD}),
                    now_iso(),
                    now_iso(),
                ),
            ).lastrowid
        added = 0
        for member_id, score, features in [(email_id, 1.0, {"self": 1.0})] + candidates:
            # Do not silently copy members from another campaign (no accidental bridging).
            existing = conn.execute(
                "SELECT campaign_id FROM guardian_campaign_members WHERE email_id=? LIMIT 1",
                (member_id,),
            ).fetchone()
            if existing and existing[0] != campaign_id:
                continue
            added += conn.execute(
                "INSERT OR IGNORE INTO guardian_campaign_members(campaign_id,email_id,similarity_score,matched_features_json,created_at) VALUES (?,?,?,?,?)",
                (campaign_id, member_id, score, json.dumps(features), now_iso()),
            ).rowcount
        campaign = _refresh(conn, campaign_id)
        conn.commit()
        activated = previous_status != "active" and campaign["status"] == "active"
    if analysis is not None:
        analysis["campaign_diagnostics"] = {
            "status": campaign["status"],
            "candidates": len(candidates),
            "minimum": MIN_EMAILS,
            "threshold": SIMILARITY_THRESHOLD,
            "count_basis": "submissions",
            "submissions_total": campaign["submissions_total"],
            "unique_emails_total": campaign["unique_emails_total"],
        }
    grew = campaign["submissions_total"] > previous_total
    if activated or ((added or grew) and campaign["status"] == "active"):
        try:
            from realtime_events import publish_event

            publish_event(
                "campaign_created" if activated else "campaign_match",
                {
                    "message": "Agrupamento de mensagens semelhantes atualizado.",
                    "campaign_code": campaign["public_code"],
                    "emails_total": campaign["emails_total"],
                    "status": campaign["status"],
                },
                visibility="public",
                email_id=email_id,
            )
        except Exception:
            logger.exception("Campanha persistida; emissão de evento falhou")
    return campaign


def campaign_for_email(email_id):
    init_intelligence_tables()
    with get_conn() as conn:
        row = conn.execute(
            "SELECT c.* FROM guardian_campaigns c JOIN guardian_campaign_members m ON m.campaign_id=c.id WHERE m.email_id=? ORDER BY c.id LIMIT 1",
            (email_id,),
        ).fetchone()
        return _public(dict(row)) if row else None


def list_public_campaigns(limit=50):
    init_intelligence_tables()
    with get_conn() as conn:
        return [
            _public(dict(r))
            for r in conn.execute(
                "SELECT * FROM guardian_campaigns WHERE status='active' AND emails_total>=? ORDER BY last_seen_at DESC LIMIT ?",
                (MIN_EMAILS, max(1, min(int(limit), 200))),
            )
        ]


def get_public_campaign(code):
    init_intelligence_tables()
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM guardian_campaigns WHERE public_code=? AND status='active' AND emails_total>=?",
            (code, MIN_EMAILS),
        ).fetchone()
        if not row:
            return None
        result = _public(dict(row))
        result["indicators_json"] = row["indicators_json"]
        domains = [
            r[0]
            for r in conn.execute(
                """SELECT l.domain FROM guardian_campaign_members m
            JOIN guardian_links l ON l.email_id=m.email_id WHERE m.campaign_id=? AND l.domain IS NOT NULL""",
                (row["id"],),
            )
        ]
        result["top_domains"] = Counter(domains).most_common(8)
        return result


def rebuild_campaigns():
    """Reconta o histórico usando submissões já salvas. Reexecutável sem inflar contagens."""
    init_intelligence_tables()
    with get_conn() as conn:
        email_ids = [row[0] for row in conn.execute("SELECT id FROM guardian_emails ORDER BY id")]
    failures = 0
    for email_id in email_ids:
        try:
            with get_conn() as conn:
                row = conn.execute("SELECT brand FROM guardian_email_fingerprints WHERE email_id=?", (email_id,)).fetchone()
            analysis = {"typosquatting": {"primary_brand": row[0] if row else None}}
            correlate_email(email_id, analysis)
        except Exception:
            failures += 1
            logger.exception("Falha ao reconstruir campanha da mensagem %s", email_id)
    # Also refresh pre-existing groups after their members were considered.
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        ids = [row[0] for row in conn.execute("SELECT id FROM guardian_campaigns")]
        for campaign_id in ids:
            _refresh(conn, campaign_id)
        conn.commit()
        active = conn.execute("SELECT COUNT(*) FROM guardian_campaigns WHERE status='active'").fetchone()[0]
        candidates = conn.execute("SELECT COUNT(*) FROM guardian_campaigns WHERE status='candidate'").fetchone()[0]
    return {"messages_processed": len(email_ids), "active": active, "candidates": candidates, "failures": failures}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true", help="Atualiza campanhas com as submissões existentes")
    args = parser.parse_args()
    if not args.rebuild:
        parser.print_help()
        return 0
    # When invoked directly, use the same .env as the running project.
    from dotenv import load_dotenv
    load_dotenv(os.getenv("GUARDIAN_ENV_PATH") or None)
    global MIN_EMAILS, SIMILARITY_THRESHOLD, COMPARE_LIMIT
    MIN_EMAILS = max(2, int(os.getenv("GUARDIAN_CAMPAIGN_MIN_EMAILS", "5")))
    SIMILARITY_THRESHOLD = float(os.getenv("GUARDIAN_CAMPAIGN_SIMILARITY", ".80"))
    COMPARE_LIMIT = max(MIN_EMAILS, int(os.getenv("GUARDIAN_CAMPAIGN_COMPARE_LIMIT", "250")))
    result = rebuild_campaigns()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 1 if result["failures"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
