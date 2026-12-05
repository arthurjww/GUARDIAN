from __future__ import annotations

import hmac
import os
import secrets
from datetime import datetime, timedelta
from typing import Optional, Tuple

from flask import Flask, has_request_context, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from guardian_db_extensions import get_conn

try:
    import pyotp  # type: ignore
except Exception:  # pragma: no cover
    pyotp = None


def _env_int(name: str, default: int, minimum: int = 0) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(minimum, value)


def _now() -> datetime:
    return datetime.utcnow()


def _now_text() -> str:
    return _now().strftime("%Y-%m-%d %H:%M:%S")


def _parse_datetime(value: object) -> Optional[datetime]:
    if not value:
        return None

    text = str(value).strip()
    candidates = (
        text,
        text.replace("Z", "+00:00"),
        text.replace("T", " "),
    )

    for candidate in candidates:
        try:
            parsed = datetime.fromisoformat(candidate)
            if parsed.tzinfo is not None:
                parsed = parsed.replace(tzinfo=None)
            return parsed
        except ValueError:
            pass

    return None


def configured_admin_user() -> str:
    return os.getenv("GUARDIAN_ADMIN_USER", "admin").strip() or "admin"


def configured_password_hash() -> str:
    return os.getenv("GUARDIAN_ADMIN_PASSWORD_HASH", "").strip()


def configured_legacy_password() -> str:
    return os.getenv("GUARDIAN_ADMIN_PASS", "")


def init_admin_security_tables() -> None:
    with get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS admin_users_secure (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT,
                last_login_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS admin_login_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT,
                ip_address TEXT,
                success INTEGER NOT NULL DEFAULT 0,
                reason TEXT,
                created_at TEXT NOT NULL
            )
            """
        )

        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_admin_login_audit_ip_created
            ON admin_login_audit(ip_address, created_at)
            """
        )

        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_admin_login_audit_user_created
            ON admin_login_audit(username, created_at)
            """
        )

        conn.commit()

    _sync_primary_admin_from_env()


def _sync_primary_admin_from_env() -> None:
    """
    Mantém a tabela de estado sincronizada com o administrador do .env.

    A senha é sempre validada diretamente contra
    GUARDIAN_ADMIN_PASSWORD_HASH. O banco é usado para estado,
    bloqueios e auditoria.
    """
    username = configured_admin_user()
    password_hash = configured_password_hash()
    legacy_password = configured_legacy_password()

    if not password_hash and legacy_password:
        password_hash = generate_password_hash(legacy_password)

    if not password_hash:
        return

    timestamp = _now_text()

    with get_conn() as conn:
        row = conn.execute(
            """
            SELECT id
            FROM admin_users_secure
            WHERE username = ?
            LIMIT 1
            """,
            (username,),
        ).fetchone()

        if row:
            conn.execute(
                """
                UPDATE admin_users_secure
                SET
                    password_hash = ?,
                    is_active = 1,
                    updated_at = ?
                WHERE username = ?
                """,
                (password_hash, timestamp, username),
            )
        else:
            conn.execute(
                """
                INSERT INTO admin_users_secure (
                    username,
                    password_hash,
                    is_active,
                    failed_attempts,
                    locked_until,
                    last_login_at,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, 1, 0, NULL, NULL, ?, ?)
                """,
                (username, password_hash, timestamp, timestamp),
            )

        conn.commit()


def _admin_row(username: str):
    with get_conn() as conn:
        return conn.execute(
            """
            SELECT
                id,
                username,
                password_hash,
                is_active,
                failed_attempts,
                locked_until,
                last_login_at,
                created_at,
                updated_at
            FROM admin_users_secure
            WHERE username = ?
            LIMIT 1
            """,
            (username,),
        ).fetchone()


def client_ip() -> str:
    if not has_request_context():
        return "127.0.0.1"

    forwarded = request.headers.get("X-Forwarded-For", "").strip()
    if forwarded:
        return forwarded.split(",", 1)[0].strip()

    return request.remote_addr or "127.0.0.1"


def _audit(
    username: str,
    *,
    success: bool,
    reason: str,
    ip_address: Optional[str] = None,
) -> None:
    ip_address = ip_address or client_ip()

    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO admin_login_audit (
                username,
                ip_address,
                success,
                reason,
                created_at
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                username,
                ip_address,
                1 if success else 0,
                reason,
                _now_text(),
            ),
        )
        conn.commit()


def _ip_rate_limited(ip_address: str) -> bool:
    max_attempts = _env_int(
        "GUARDIAN_ADMIN_IP_MAX_ATTEMPTS",
        12,
        minimum=0,
    )
    if max_attempts <= 0:
        return False

    window_minutes = _env_int(
        "GUARDIAN_ADMIN_IP_WINDOW_MINUTES",
        10,
        minimum=1,
    )

    cutoff = (
        _now() - timedelta(minutes=window_minutes)
    ).strftime("%Y-%m-%d %H:%M:%S")

    with get_conn() as conn:
        row = conn.execute(
            """
            SELECT COUNT(*) AS total
            FROM admin_login_audit
            WHERE ip_address = ?
              AND success = 0
              AND reason IN (
                  'invalid_credentials',
                  'invalid_totp'
              )
              AND datetime(created_at) >= datetime(?)
            """,
            (ip_address, cutoff),
        ).fetchone()

    return bool(row and int(row["total"] or 0) >= max_attempts)


def csrf_token() -> str:
    token = session.get("_guardian_admin_csrf")

    if not token:
        token = secrets.token_urlsafe(32)
        session["_guardian_admin_csrf"] = token

    return str(token)


def validate_csrf_request() -> bool:
    if not has_request_context():
        return False

    expected = session.get("_guardian_admin_csrf", "")
    supplied = (
        request.form.get("csrf_token")
        or request.headers.get("X-CSRF-Token")
        or request.headers.get("X-CSRFToken")
        or ""
    )

    if not expected or not supplied:
        return False

    return hmac.compare_digest(str(expected), str(supplied))


def totp_enabled() -> bool:
    return bool(os.getenv("GUARDIAN_ADMIN_TOTP_SECRET", "").strip())


def _verify_totp(code: str) -> Tuple[bool, str]:
    secret = os.getenv("GUARDIAN_ADMIN_TOTP_SECRET", "").strip()

    if not secret:
        return True, "ok"

    if pyotp is None:
        return False, "totp_dependency_missing"

    clean_code = str(code or "").strip()
    if not clean_code:
        return False, "invalid_totp"

    try:
        valid = pyotp.TOTP(secret).verify(clean_code, valid_window=1)
    except Exception:
        valid = False

    return (True, "ok") if valid else (False, "invalid_totp")


def _password_matches(supplied_password: str) -> Tuple[bool, str]:
    """
    A fonte de verdade é o .env.
    O hash armazenado no SQLite não participa da decisão de login.
    """
    password_hash = configured_password_hash()

    if password_hash:
        try:
            return (
                bool(check_password_hash(password_hash, supplied_password)),
                "hash",
            )
        except (TypeError, ValueError):
            return False, "invalid_hash"

    legacy_password = configured_legacy_password()

    if legacy_password:
        return (
            hmac.compare_digest(
                str(legacy_password),
                str(supplied_password),
            ),
            "legacy",
        )

    return False, "not_configured"


def verify_admin_credentials(
    username: str,
    password: str,
    totp_code: str = "",
) -> Tuple[bool, str]:
    init_admin_security_tables()

    attempted_user = str(username or "").strip()
    supplied_password = str(password or "")
    expected_user = configured_admin_user()
    ip_address = client_ip()

    if _ip_rate_limited(ip_address):
        _audit(
            attempted_user,
            success=False,
            reason="ip_rate_limited",
            ip_address=ip_address,
        )
        return False, "ip_rate_limited"

    if not hmac.compare_digest(attempted_user, expected_user):
        _audit(
            attempted_user,
            success=False,
            reason="invalid_credentials",
            ip_address=ip_address,
        )
        return False, "invalid_credentials"

    row = _admin_row(expected_user)

    if row and not bool(row["is_active"]):
        _audit(
            attempted_user,
            success=False,
            reason="account_disabled",
            ip_address=ip_address,
        )
        return False, "account_disabled"

    if row:
        locked_until = _parse_datetime(row["locked_until"])

        if locked_until is not None and locked_until > _now():
            _audit(
                attempted_user,
                success=False,
                reason="account_locked",
                ip_address=ip_address,
            )
            return False, "account_locked"

        if locked_until is not None:
            with get_conn() as conn:
                conn.execute(
                    """
                    UPDATE admin_users_secure
                    SET
                        failed_attempts = 0,
                        locked_until = NULL,
                        updated_at = ?
                    WHERE username = ?
                    """,
                    (_now_text(), expected_user),
                )
                conn.commit()

    password_ok, password_source = _password_matches(supplied_password)

    if not password_ok:
        if password_source == "not_configured":
            _audit(
                attempted_user,
                success=False,
                reason="admin_password_not_configured",
                ip_address=ip_address,
            )
            return False, "admin_password_not_configured"

        if password_source == "invalid_hash":
            _audit(
                attempted_user,
                success=False,
                reason="invalid_password_hash",
                ip_address=ip_address,
            )
            return False, "invalid_password_hash"

        max_failed = _env_int(
            "GUARDIAN_ADMIN_MAX_FAILED_ATTEMPTS",
            7,
            minimum=1,
        )
        lock_minutes = _env_int(
            "GUARDIAN_ADMIN_LOCK_MINUTES",
            20,
            minimum=1,
        )

        failed_attempts = (
            int(row["failed_attempts"] or 0)
            if row
            else 0
        ) + 1

        locked_until_text = None
        reason = "invalid_credentials"

        if failed_attempts >= max_failed:
            locked_until_text = (
                _now() + timedelta(minutes=lock_minutes)
            ).strftime("%Y-%m-%d %H:%M:%S")
            reason = "account_locked"

        with get_conn() as conn:
            conn.execute(
                """
                UPDATE admin_users_secure
                SET
                    failed_attempts = ?,
                    locked_until = ?,
                    updated_at = ?
                WHERE username = ?
                """,
                (
                    failed_attempts,
                    locked_until_text,
                    _now_text(),
                    expected_user,
                ),
            )
            conn.commit()

        _audit(
            attempted_user,
            success=False,
            reason=reason,
            ip_address=ip_address,
        )
        return False, reason

    totp_ok, totp_reason = _verify_totp(totp_code)

    if not totp_ok:
        _audit(
            attempted_user,
            success=False,
            reason=totp_reason,
            ip_address=ip_address,
        )
        return False, totp_reason

    with get_conn() as conn:
        conn.execute(
            """
            UPDATE admin_users_secure
            SET
                failed_attempts = 0,
                locked_until = NULL,
                last_login_at = ?,
                updated_at = ?
            WHERE username = ?
            """,
            (_now_text(), _now_text(), expected_user),
        )
        conn.commit()

    _audit(
        attempted_user,
        success=True,
        reason="ok",
        ip_address=ip_address,
    )

    return True, "ok"


def init_admin_security(app: Flask) -> None:
    """
    Inicializa a camada de segurança.

    Esta função NÃO altera SESSION_COOKIE_SECURE.
    Essa configuração deve permanecer sob controle do admin_app.py.
    """
    init_admin_security_tables()

    @app.context_processor
    def _guardian_admin_security_context():
        return {
            "csrf_token": csrf_token,
            "totp_enabled": totp_enabled(),
        }
