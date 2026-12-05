from __future__ import annotations

import json
import re
from email.message import Message
from email.utils import parseaddr
from typing import Any, Optional

from guardian_db_extensions import get_conn, init_intelligence_tables, now_iso


def _domain(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    address = parseaddr(str(value))[1] or str(value)
    if "@" not in address:
        return None
    return address.rsplit("@", 1)[-1].strip().lower().strip("<>") or None


def _message_id_domain(value: Optional[str]) -> Optional[str]:
    if not value or "@" not in value:
        return None
    return value.rsplit("@", 1)[-1].strip().strip(">< ").lower() or None


def save_email_headers(email_id: int, msg: Message) -> None:
    init_intelligence_tables()
    received = msg.get_all("Received", []) or []
    headers: dict[str, Any] = {}
    for key, value in msg.items():
        if key in headers:
            previous = headers[key]
            if not isinstance(previous, list):
                previous = [previous]
            previous.append(str(value))
            headers[key] = previous
        else:
            headers[key] = str(value)

    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO guardian_email_headers (
                email_id, from_header, reply_to, return_path, message_id,
                authentication_results, received_json, all_headers_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(email_id) DO UPDATE SET
                from_header=excluded.from_header,
                reply_to=excluded.reply_to,
                return_path=excluded.return_path,
                message_id=excluded.message_id,
                authentication_results=excluded.authentication_results,
                received_json=excluded.received_json,
                all_headers_json=excluded.all_headers_json
            """,
            (
                email_id,
                str(msg.get("From") or ""),
                str(msg.get("Reply-To") or ""),
                str(msg.get("Return-Path") or ""),
                str(msg.get("Message-ID") or ""),
                "\n".join(
                    str(v) for v in (msg.get_all("Authentication-Results", []) or [])
                ),
                json.dumps([str(v) for v in received], ensure_ascii=False),
                json.dumps(headers, ensure_ascii=False),
                now_iso(),
            ),
        )
        conn.commit()


def _auth_result(text: str, name: str) -> str:
    match = re.search(
        rf"(?:^|[;\s]){re.escape(name)}\s*=\s*([a-zA-Z0-9_-]+)", text or "", re.I
    )
    return match.group(1).lower() if match else "unknown"


def analyze_header_record(record: dict[str, Any]) -> dict[str, Any]:
    auth = str(record.get("authentication_results") or "")
    spf = _auth_result(auth, "spf")
    dkim = _auth_result(auth, "dkim")
    dmarc = _auth_result(auth, "dmarc")

    from_domain = _domain(record.get("from_header"))
    reply_domain = _domain(record.get("reply_to"))
    return_domain = _domain(record.get("return_path"))
    message_id_domain = _message_id_domain(record.get("message_id"))

    findings: list[dict[str, Any]] = []

    def add(
        label: str, risk: float, confidence: float, description: str, value: str = ""
    ) -> None:
        findings.append(
            {
                "type": "email_header",
                "label": label,
                "risk": risk,
                "confidence": confidence,
                "description": description,
                "value": value or None,
                "source": "email_header_analyzer",
            }
        )

    for protocol, status in (("SPF", spf), ("DKIM", dkim), ("DMARC", dmarc)):
        if status in {"fail", "softfail", "temperror", "permerror"}:
            risk = 1.25 if protocol != "DMARC" else 1.6
            add(
                f"{protocol} com falha",
                risk,
                0.92,
                f"O resultado de autenticação {protocol} foi {status}.",
                status,
            )
        elif status == "pass":
            add(
                f"{protocol}: pass declarado",
                0.0,
                0.5,
                f"O cabeçalho declara {protocol}=pass. O Guardian não revalidou a autenticidade desse resultado.",
                status,
            )

    if from_domain and reply_domain and from_domain != reply_domain:
        add(
            "Reply-To diferente do remetente",
            1.7,
            0.9,
            "A resposta seria enviada para um domínio diferente daquele apresentado no campo From.",
            f"{from_domain} → {reply_domain}",
        )

    if from_domain and return_domain and from_domain != return_domain:
        add(
            "Return-Path diferente do remetente",
            0.8,
            0.72,
            "O domínio usado para retornos técnicos não coincide com o domínio apresentado ao usuário.",
            f"{from_domain} → {return_domain}",
        )

    if from_domain and message_id_domain and from_domain != message_id_domain:
        add(
            "Message-ID de domínio diferente",
            0.35,
            0.52,
            "O Message-ID foi emitido por outro domínio. Isso pode ser legítimo em provedores terceirizados, por isso possui peso baixo.",
            f"{from_domain} → {message_id_domain}",
        )

    received = []
    try:
        received = json.loads(record.get("received_json") or "[]")
    except Exception:
        pass

    return {
        "available": True,
        "authentication_source": "unverified_header",
        "spf": spf,
        "dkim": dkim,
        "dmarc": dmarc,
        "from_domain": from_domain,
        "reply_to_domain": reply_domain,
        "return_path_domain": return_domain,
        "message_id_domain": message_id_domain,
        "received_hops": len(received),
        "findings": findings,
    }


def analyze_email_headers(email_id: Optional[int]) -> dict[str, Any]:
    if not email_id:
        return {"available": False, "reason": "email_id_missing", "findings": []}
    init_intelligence_tables()
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM guardian_email_headers WHERE email_id = ? LIMIT 1",
            (email_id,),
        ).fetchone()
    if not row:
        return {"available": False, "reason": "headers_not_stored", "findings": []}
    return analyze_header_record(dict(row))


def analyze_message_headers(msg: Message) -> dict[str, Any]:
    received = msg.get_all("Received", []) or []
    record = {
        "from_header": str(msg.get("From") or ""),
        "reply_to": str(msg.get("Reply-To") or ""),
        "return_path": str(msg.get("Return-Path") or ""),
        "message_id": str(msg.get("Message-ID") or ""),
        "authentication_results": "\n".join(
            str(v) for v in (msg.get_all("Authentication-Results", []) or [])
        ),
        "received_json": json.dumps([str(v) for v in received], ensure_ascii=False),
    }
    return analyze_header_record(record)
