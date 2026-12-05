from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Optional

from guardian_db_extensions import get_conn, init_intelligence_tables, now_iso


def create_analysis_run(
    *,
    source_type: str,
    source_id: Optional[int] = None,
    email_id: Optional[int] = None,
    public_code: Optional[str] = None,
    started_at: Optional[str] = None,
) -> int:
    init_intelligence_tables()
    created = now_iso()
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO guardian_analysis_runs
            (public_code, source_type, source_id, email_id, status, started_at, created_at)
            VALUES (?, ?, ?, ?, 'running', ?, ?)
            """,
            (public_code, source_type, source_id, email_id, started_at or created, created),
        )
        conn.commit()
        return int(cur.lastrowid)


def add_step(run_id: int, step: str, duration_ms: float, details: Optional[dict[str, Any]] = None, status: str = "completed") -> None:
    init_intelligence_tables()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO guardian_analysis_steps
            (analysis_run_id, step, status, duration_ms, details_json, started_at, finished_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (run_id, step, status, round(float(duration_ms), 3), json.dumps(details or {}, ensure_ascii=False), now_iso(), now_iso()),
        )
        conn.commit()


def finish_analysis_run(
    run_id: int,
    *,
    result: Optional[dict[str, Any]] = None,
    public_code: Optional[str] = None,
    duration_ms: Optional[float] = None,
    error: Optional[str] = None,
) -> None:
    init_intelligence_tables()
    result = result or {}
    explanation = result.get("score_explanation") or {}
    with get_conn() as conn:
        conn.execute(
            """
            UPDATE guardian_analysis_runs
            SET public_code = COALESCE(?, public_code),
                status = ?, risk_score = ?, confidence_score = ?, classification = ?,
                finished_at = ?, duration_ms = ?, score_explanation_json = ?, error = ?
            WHERE id = ?
            """,
            (
                public_code,
                "failed" if error else "completed",
                result.get("risk_score", result.get("score")),
                result.get("confidence_score"),
                result.get("classification", result.get("risk_level")),
                now_iso(),
                duration_ms,
                json.dumps(explanation, ensure_ascii=False),
                error,
                run_id,
            ),
        )
        conn.commit()


def list_analysis_runs(limit: int = 200) -> list[dict[str, Any]]:
    init_intelligence_tables()
    with get_conn() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM guardian_analysis_runs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()]


def get_analysis_run(run_id: int) -> Optional[dict[str, Any]]:
    init_intelligence_tables()
    with get_conn() as conn:
        run = conn.execute("SELECT * FROM guardian_analysis_runs WHERE id = ?", (run_id,)).fetchone()
        if not run:
            return None
        payload = dict(run)
        payload["steps"] = [dict(r) for r in conn.execute(
            "SELECT * FROM guardian_analysis_steps WHERE analysis_run_id = ? ORDER BY id ASC", (run_id,)
        ).fetchall()]
        return payload
