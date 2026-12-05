from __future__ import annotations

import json
import os
from typing import Any, Optional

from guardian_db_extensions import get_conn, init_intelligence_tables, now_iso

try:
    from flask_socketio import SocketIO
except Exception:  # optional dependency
    SocketIO = None  # type: ignore


def _origins() -> list[str]:
    values = [
        os.getenv("GUARDIAN_PUBLIC_ORIGIN", "https://fraudguardian.com.br"),
        os.getenv("GUARDIAN_ADMIN_ORIGIN", "https://admin.fraudguardian.com.br"),
    ]
    if os.getenv("GUARDIAN_ALLOW_LOCAL_SOCKET", "1") == "1":
        values.extend(["http://localhost:5000", "http://127.0.0.1:5000", "http://localhost:5001", "http://127.0.0.1:5001"])
    return [v for v in values if v]


socketio = None
if SocketIO is not None:
    socketio = SocketIO(
        cors_allowed_origins=_origins(),
        message_queue=os.getenv("GUARDIAN_REDIS_URL") or None,
        async_mode=os.getenv("GUARDIAN_SOCKETIO_ASYNC_MODE", "threading"),
        logger=False,
        engineio_logger=False,
        ping_timeout=20,
        ping_interval=25,
    )


def init_socketio(app) -> Any:
    if socketio is not None:
        socketio.init_app(app)
    return socketio


def public_payload(event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    allowed = {
        "event", "message", "classification", "risk_score", "campaign_code", "campaign_name",
        "emails_total", "target_brand", "status", "duration_ms", "analysis_type", "created_at",
    }
    safe = {k: v for k, v in payload.items() if k in allowed}
    safe["event"] = event_type
    return safe


def publish_event(
    event_type: str,
    payload: Optional[dict[str, Any]] = None,
    *,
    visibility: str = "admin",
    analysis_run_id: Optional[int] = None,
    email_id: Optional[int] = None,
) -> None:
    init_intelligence_tables()
    payload = dict(payload or {})
    payload.setdefault("created_at", now_iso())
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO guardian_realtime_events
            (event_type, visibility, analysis_run_id, email_id, payload_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (event_type, visibility, analysis_run_id, email_id, json.dumps(payload, ensure_ascii=False), payload["created_at"]),
        )
        conn.commit()

    if socketio is None:
        return
    try:
        socketio.emit(event_type, payload, namespace="/admin")
        if visibility == "public":
            socketio.emit(event_type, public_payload(event_type, payload), namespace="/live")
    except Exception:
        pass


def recent_events(visibility: str = "public", limit: int = 50) -> list[dict[str, Any]]:
    init_intelligence_tables()
    with get_conn() as conn:
        if visibility == "public":
            rows = conn.execute(
                "SELECT * FROM guardian_realtime_events WHERE visibility='public' ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM guardian_realtime_events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
    out = []
    for row in reversed(rows):
        item = dict(row)
        try:
            item["payload"] = json.loads(item.pop("payload_json") or "{}")
        except Exception:
            item["payload"] = {}
        out.append(item)
    return out

# Protege o namespace administrativo usando a mesma sessão Flask do painel.
if socketio is not None:
    @socketio.on("connect", namespace="/admin")
    def _admin_socket_connect(auth=None):  # pragma: no cover - depende de runtime Socket.IO
        try:
            from flask import session
            if not session.get("admin_logged"):
                return False
        except Exception:
            return False
        return True

    @socketio.on("connect", namespace="/live")
    def _public_socket_connect(auth=None):  # pragma: no cover
        return True
