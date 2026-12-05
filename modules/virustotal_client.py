"""
GUARDIAN AI - VirusTotal Client
===============================

Cliente centralizado para VirusTotal API v3.

Objetivos desta versão:
- nunca manter ``uploaded_pending`` preso no cache por dias;
- retomar uma análise já enviada usando ``analysis_id``;
- evitar reenvio duplicado de arquivos;
- limitar consultas ao VirusTotal enquanto a análise está pendente;
- permitir que a página do relatório consulte o estado até a análise terminar;
- manter compatibilidade com ``guardian_analyzer.py``.

Por padrão, arquivos desconhecidos só são enviados quando
GUARDIAN_VT_UPLOAD_UNKNOWN=1.
"""
from __future__ import annotations

import hashlib
import os
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, Optional

import requests
from dotenv import load_dotenv

try:  # pragma: no cover
    from db import get_virustotal_cache, save_virustotal_cache
except Exception:  # pragma: no cover
    from modules.db import get_virustotal_cache, save_virustotal_cache


# ==========================================================
# AMBIENTE / CONFIGURAÇÃO
# ==========================================================

MODULE_ROOT = Path(__file__).resolve().parent
_PARENT_ROOT = MODULE_ROOT.parent
PROJECT_ROOT = _PARENT_ROOT if any((
    (_PARENT_ROOT / "Templates").exists(),
    (_PARENT_ROOT / "templates").exists(),
    (_PARENT_ROOT / ".env").exists(),
    (_PARENT_ROOT / "guardian.db").exists(),
)) else MODULE_ROOT

EXPLICIT_ENV_PATH = os.getenv("GUARDIAN_ENV_PATH", "").strip()
if EXPLICIT_ENV_PATH:
    load_dotenv(EXPLICIT_ENV_PATH, override=False)
else:
    project_env = PROJECT_ROOT / ".env"
    module_env = MODULE_ROOT / ".env"
    if project_env.exists():
        load_dotenv(project_env, override=False)
    elif module_env.exists():
        load_dotenv(module_env, override=False)
    else:
        load_dotenv(override=False)


def _env_bool(name: str, default: str = "0") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)).strip())
    except Exception:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)).strip())
    except Exception:
        return default


def get_virustotal_config() -> Dict[str, Any]:
    """Lê a configuração em tempo de execução."""
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    return {
        "base_url": os.getenv(
            "VIRUSTOTAL_BASE_URL",
            "https://www.virustotal.com/api/v3",
        ).strip().rstrip("/"),
        "api_key": api_key,
        "enabled": _env_bool("GUARDIAN_VT_ENABLED", "1"),
        "upload_unknown": _env_bool("GUARDIAN_VT_UPLOAD_UNKNOWN", "0"),
        "timeout": _env_int("GUARDIAN_VT_TIMEOUT", 20),
        "cache_days": _env_int("GUARDIAN_VT_CACHE_DAYS", 7),
        "not_found_cache_hours": _env_int("GUARDIAN_VT_NOT_FOUND_CACHE_HOURS", 6),
        # Pending precisa expirar rápido para que o site consulte novamente.
        "pending_cache_seconds": _env_int("GUARDIAN_VT_PENDING_CACHE_SECONDS", 15),
        "transient_cache_seconds": _env_int("GUARDIAN_VT_TRANSIENT_CACHE_SECONDS", 45),
        # Espera inicial é opcional. O padrão favorece relatório rápido + polling no site.
        "wait_initial": _env_bool("GUARDIAN_VT_WAIT_INITIAL", "0"),
        "poll_attempts": _env_int("GUARDIAN_VT_POLL_ATTEMPTS", 4),
        "poll_interval": _env_float("GUARDIAN_VT_POLL_INTERVAL", 3.0),
        "upload_max_bytes": _env_int(
            "GUARDIAN_VT_UPLOAD_MAX_BYTES",
            32 * 1024 * 1024,
        ),
    }


def virustotal_status() -> Dict[str, Any]:
    """Status seguro para diagnóstico; nunca retorna a chave completa."""
    cfg = get_virustotal_config()
    key = str(cfg["api_key"] or "")
    env_path = Path(EXPLICIT_ENV_PATH).expanduser() if EXPLICIT_ENV_PATH else (PROJECT_ROOT / ".env")
    return {
        "enabled": bool(cfg["enabled"]),
        "api_key_configured": bool(key),
        "api_key_preview": (
            key[:4] + "..." + key[-4:]
            if len(key) >= 10
            else ("configured" if key else "")
        ),
        "base_url": cfg["base_url"],
        "upload_unknown": bool(cfg["upload_unknown"]),
        "wait_initial": bool(cfg["wait_initial"]),
        "pending_cache_seconds": int(cfg["pending_cache_seconds"]),
        "env_file": str(env_path.resolve()),
        "env_file_exists": env_path.exists(),
    }


# ==========================================================
# HELPERS
# ==========================================================

PENDING_STATUSES = {
    "uploaded_pending",
    "queued",
    "pending",
    "in-progress",
    "in_progress",
    "running",
}

TRANSIENT_STATUSES = {
    "rate_limited",
    "error",
    "upload_error",
    "analysis_error",
}


def sha256_file(file_path: str) -> str:
    digest = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _headers() -> Dict[str, str]:
    cfg = get_virustotal_config()
    return {
        "x-apikey": str(cfg["api_key"]),
        "accept": "application/json",
    }


def _parse_timestamp(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value))
    except Exception:
        return None


def _cache_age_seconds(row: Dict[str, Any]) -> Optional[float]:
    checked = _parse_timestamp(row.get("last_checked_at"))
    if not checked:
        return None
    return max(0.0, (datetime.now() - checked).total_seconds())


def _cache_is_fresh(row: Dict[str, Any]) -> bool:
    """Validade de cache por estado.

    O ponto crítico é: ``uploaded_pending`` jamais usa o TTL de vários dias.
    """
    cfg = get_virustotal_config()
    checked = _parse_timestamp(row.get("last_checked_at"))
    if not checked:
        return False

    status = str(row.get("status") or "").strip().lower()
    age = _cache_age_seconds(row)
    if age is None:
        return False

    if status in PENDING_STATUSES:
        return age < max(1, int(cfg["pending_cache_seconds"]))

    if status in TRANSIENT_STATUSES:
        return age < max(1, int(cfg["transient_cache_seconds"]))

    if status == "not_found":
        return checked >= datetime.now() - timedelta(
            hours=max(0, int(cfg["not_found_cache_hours"]))
        )

    return checked >= datetime.now() - timedelta(
        days=max(0, int(cfg["cache_days"]))
    )


def _cached_result(row: Dict[str, Any], sha256: str) -> Dict[str, Any]:
    raw_result = row.get("result") or {}
    result = dict(raw_result) if isinstance(raw_result, dict) else {}
    result.update({
        "status": row.get("status") or result.get("status") or "unknown",
        "sha256": sha256,
        "source": "virustotal_cache",
        "cache_hit": True,
        "malicious": int(row.get("malicious") or 0),
        "suspicious": int(row.get("suspicious") or 0),
        "harmless": int(row.get("harmless") or 0),
        "undetected": int(row.get("undetected") or 0),
        "timeout": int(row.get("timeout") or 0),
        "total_engines": int(row.get("total_engines") or 0),
        "analysis_id": row.get("analysis_id") or result.get("analysis_id"),
        "last_analysis_date": row.get("last_analysis_date") or result.get("last_analysis_date"),
    })
    return result


def _stats_from_file_object(payload: Dict[str, Any], *, source: str) -> Dict[str, Any]:
    data = payload.get("data") or {}
    attrs = data.get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    raw_engines = attrs.get("last_analysis_results") or {}

    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    harmless = int(stats.get("harmless") or 0)
    undetected = int(stats.get("undetected") or 0)
    timeout = int(stats.get("timeout") or 0)
    total = sum(int(v or 0) for v in stats.values() if isinstance(v, (int, float)))

    engines = []
    if isinstance(raw_engines, dict):
        for engine_id, engine_data in raw_engines.items():
            if not isinstance(engine_data, dict):
                continue
            engines.append({
                "id": str(engine_id),
                "name": engine_data.get("engine_name") or str(engine_id),
                "version": engine_data.get("engine_version"),
                "update": engine_data.get("engine_update"),
                "category": str(engine_data.get("category") or "unknown"),
                "result": engine_data.get("result"),
                "method": engine_data.get("method"),
            })

    order = {"malicious": 0, "suspicious": 1, "harmless": 2, "undetected": 3}
    engines.sort(
        key=lambda item: (
            order.get(str(item.get("category")), 9),
            str(item.get("name") or "").lower(),
        )
    )

    return {
        "status": "found",
        "source": source,
        "sha256": str(data.get("id") or ""),
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "timeout": timeout,
        "total_engines": total,
        "last_analysis_date": attrs.get("last_analysis_date"),
        "meaningful_name": attrs.get("meaningful_name"),
        "type_description": attrs.get("type_description"),
        "reputation": attrs.get("reputation"),
        "engines": engines,
        "raw": payload,
    }


# ==========================================================
# VIRUSTOTAL API
# ==========================================================


def get_file_report(sha256: str) -> Dict[str, Any]:
    cfg = get_virustotal_config()
    if not cfg["enabled"]:
        return {"status": "disabled", "sha256": sha256, "source": "virustotal"}
    if not cfg["api_key"]:
        return {"status": "no_api_key", "sha256": sha256, "source": "virustotal"}

    response = requests.get(
        f"{cfg['base_url']}/files/{sha256}",
        headers=_headers(),
        timeout=int(cfg["timeout"]),
    )

    if response.status_code == 404:
        return {"status": "not_found", "sha256": sha256, "source": "virustotal"}
    if response.status_code == 429:
        return {
            "status": "rate_limited",
            "sha256": sha256,
            "source": "virustotal",
            "http_status": 429,
        }

    response.raise_for_status()
    return _stats_from_file_object(response.json(), source="virustotal")


def upload_file(file_path: str) -> Dict[str, Any]:
    cfg = get_virustotal_config()
    if not cfg["enabled"]:
        return {"status": "disabled", "source": "virustotal"}
    if not cfg["api_key"]:
        return {"status": "no_api_key", "source": "virustotal"}

    path = Path(file_path)
    if not path.exists() or not path.is_file():
        return {
            "status": "file_missing",
            "source": "virustotal",
            "file_path": str(path),
        }

    if path.stat().st_size > int(cfg["upload_max_bytes"]):
        return {
            "status": "too_large_for_configured_upload",
            "source": "virustotal",
            "size_bytes": path.stat().st_size,
            "limit_bytes": int(cfg["upload_max_bytes"]),
        }

    with path.open("rb") as f:
        response = requests.post(
            f"{cfg['base_url']}/files",
            headers=_headers(),
            files={"file": (path.name, f)},
            timeout=max(int(cfg["timeout"]), 60),
        )

    if response.status_code == 429:
        return {
            "status": "rate_limited",
            "source": "virustotal",
            "http_status": 429,
        }

    response.raise_for_status()
    payload = response.json()
    analysis_id = (payload.get("data") or {}).get("id")
    return {
        "status": "uploaded",
        "source": "virustotal",
        "analysis_id": analysis_id,
        "raw": payload,
    }


def get_analysis(analysis_id: str) -> Dict[str, Any]:
    cfg = get_virustotal_config()
    if not cfg["enabled"]:
        return {"status": "disabled", "analysis_id": analysis_id, "source": "virustotal"}
    if not cfg["api_key"]:
        return {"status": "no_api_key", "analysis_id": analysis_id, "source": "virustotal"}

    response = requests.get(
        f"{cfg['base_url']}/analyses/{analysis_id}",
        headers=_headers(),
        timeout=int(cfg["timeout"]),
    )
    if response.status_code == 429:
        return {
            "status": "rate_limited",
            "analysis_id": analysis_id,
            "source": "virustotal",
        }

    response.raise_for_status()
    payload = response.json()
    attrs = (payload.get("data") or {}).get("attributes") or {}
    return {
        "status": str(attrs.get("status") or "unknown"),
        "analysis_id": analysis_id,
        "stats": attrs.get("stats") or {},
        "raw": payload,
        "source": "virustotal",
    }


# ==========================================================
# CACHE / RETOMADA DE ANÁLISE
# ==========================================================


def _save_cache(result: Dict[str, Any], sha256: str, *, submitted: bool = False) -> None:
    cache_result = {k: v for k, v in result.items() if k != "raw"}
    try:
        save_virustotal_cache(
            sha256=sha256,
            status=str(result.get("status") or "unknown"),
            malicious=int(result.get("malicious") or 0),
            suspicious=int(result.get("suspicious") or 0),
            harmless=int(result.get("harmless") or 0),
            undetected=int(result.get("undetected") or 0),
            timeout=int(result.get("timeout") or 0),
            total_engines=int(result.get("total_engines") or 0),
            analysis_id=result.get("analysis_id"),
            last_analysis_date=result.get("last_analysis_date"),
            result=cache_result,
            submitted=submitted,
        )
    except Exception:
        # O cache nunca deve derrubar a análise principal.
        pass


def _pending_payload(
    sha256: str,
    analysis_id: Optional[str],
    *,
    analysis_status: Optional[str] = None,
    source: str = "virustotal",
) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "status": "uploaded_pending",
        "sha256": sha256,
        "analysis_id": analysis_id,
        "source": source,
        "pending": True,
    }
    if analysis_status:
        payload["analysis_status"] = analysis_status
    return payload


def _resume_pending_analysis(
    cached: Dict[str, Any],
    sha256: str,
    *,
    force_refresh: bool = False,
) -> Dict[str, Any]:
    """Retoma uma submissão pendente sem reenviar o arquivo."""
    if not force_refresh and _cache_is_fresh(cached):
        return _cached_result(cached, sha256)

    analysis_id = cached.get("analysis_id")

    # Se por alguma razão o analysis_id não foi persistido, ainda podemos consultar
    # diretamente pelo hash; se o processamento terminou, o arquivo já aparecerá.
    if not analysis_id:
        try:
            fresh = get_file_report(sha256)
        except requests.RequestException as exc:
            return {
                "status": "error",
                "sha256": sha256,
                "source": "virustotal",
                "error": repr(exc),
            }

        if fresh.get("status") == "found":
            fresh["sha256"] = sha256
            _save_cache(fresh, sha256, submitted=True)
            return fresh

        pending = _pending_payload(sha256, None)
        _save_cache(pending, sha256, submitted=True)
        return pending

    try:
        analysis = get_analysis(str(analysis_id))
    except requests.RequestException as exc:
        # Mantém o pending anterior. Um erro temporário não deve apagar o analysis_id.
        pending = _pending_payload(
            sha256,
            str(analysis_id),
            analysis_status="temporary_error",
        )
        pending["error"] = repr(exc)
        return pending

    analysis_status = str(analysis.get("status") or "unknown").lower()

    if analysis_status == "completed":
        try:
            fresh = get_file_report(sha256)
        except requests.RequestException as exc:
            pending = _pending_payload(
                sha256,
                str(analysis_id),
                analysis_status="completed_waiting_file_object",
            )
            pending["error"] = repr(exc)
            return pending

        if fresh.get("status") == "found":
            fresh["analysis_id"] = analysis_id
            fresh["sha256"] = sha256
            fresh["uploaded"] = True
            fresh["pending"] = False
            _save_cache(fresh, sha256, submitted=True)
            return fresh

        # A análise pode estar completed alguns instantes antes do objeto File ficar
        # disponível. Mantém pending e tenta de novo no próximo polling do site.
        pending = _pending_payload(
            sha256,
            str(analysis_id),
            analysis_status="completed_waiting_file_object",
        )
        _save_cache(pending, sha256, submitted=True)
        return pending

    if analysis_status == "rate_limited":
        # Não substitui o pending por rate_limited; preserva a submissão em andamento.
        return _pending_payload(
            sha256,
            str(analysis_id),
            analysis_status="rate_limited",
        )

    if analysis_status in {"failed", "error"}:
        failed = {
            "status": "analysis_error",
            "sha256": sha256,
            "analysis_id": analysis_id,
            "source": "virustotal",
            "analysis_status": analysis_status,
        }
        _save_cache(failed, sha256, submitted=True)
        return failed

    pending = _pending_payload(
        sha256,
        str(analysis_id),
        analysis_status=analysis_status,
    )
    _save_cache(pending, sha256, submitted=True)
    return pending


# ==========================================================
# FLUXO PÚBLICO
# ==========================================================


def scan_file(
    file_path: str,
    sha256: Optional[str] = None,
    *,
    force_refresh: bool = False,
    wait_for_completion: Optional[bool] = None,
) -> Dict[str, Any]:
    """Consulta um arquivo no VirusTotal.

    ``force_refresh`` ignora o pequeno TTL de estados temporários.
    ``wait_for_completion`` controla se a primeira submissão bloqueia aguardando o VT.
    O padrão é ``GUARDIAN_VT_WAIT_INITIAL=0`` para o site assumir o polling.
    """
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        return {
            "status": "file_missing",
            "file_path": str(path),
            "source": "virustotal",
        }

    sha256 = sha256 or sha256_file(str(path))
    cfg = get_virustotal_config()

    if not cfg["enabled"]:
        return {"status": "disabled", "sha256": sha256, "source": "virustotal"}
    if not cfg["api_key"]:
        return {"status": "no_api_key", "sha256": sha256, "source": "virustotal"}

    try:
        cached = get_virustotal_cache(sha256)
    except Exception:
        cached = None

    if cached:
        cached_status = str(cached.get("status") or "").strip().lower()

        if cached_status in PENDING_STATUSES:
            return _resume_pending_analysis(
                cached,
                sha256,
                force_refresh=force_refresh,
            )

        if not force_refresh and _cache_is_fresh(cached):
            # Se o arquivo já foi encontrado, o cache de dias é apropriado.
            # Para not_found, só reutiliza se upload automático estiver desligado.
            if cached_status != "not_found" or not bool(cfg["upload_unknown"]):
                return _cached_result(cached, sha256)

    try:
        result = get_file_report(sha256)
    except requests.RequestException as exc:
        error = {
            "status": "error",
            "sha256": sha256,
            "source": "virustotal",
            "error": repr(exc),
        }
        _save_cache(error, sha256)
        return error

    if result.get("status") == "found":
        result["sha256"] = sha256
        result["pending"] = False
        _save_cache(result, sha256)
        return result

    if result.get("status") != "not_found":
        _save_cache(result, sha256)
        return result

    _save_cache(result, sha256)

    if not bool(cfg["upload_unknown"]):
        result["upload_allowed"] = False
        result["pending"] = False
        return result

    try:
        upload = upload_file(str(path))
    except requests.RequestException as exc:
        error = {
            "status": "upload_error",
            "sha256": sha256,
            "source": "virustotal",
            "error": repr(exc),
        }
        _save_cache(error, sha256)
        return error

    analysis_id = upload.get("analysis_id")
    if upload.get("status") != "uploaded" or not analysis_id:
        upload["sha256"] = sha256
        upload["pending"] = False
        _save_cache(upload, sha256)
        return upload

    pending = _pending_payload(sha256, str(analysis_id))
    _save_cache(pending, sha256, submitted=True)

    should_wait = bool(cfg["wait_initial"]) if wait_for_completion is None else bool(wait_for_completion)
    if not should_wait:
        return pending

    for _ in range(max(0, int(cfg["poll_attempts"]))):
        time.sleep(max(0.0, float(cfg["poll_interval"])))
        try:
            cached_now = get_virustotal_cache(sha256) or {
                "status": "uploaded_pending",
                "analysis_id": analysis_id,
            }
        except Exception:
            cached_now = {
                "status": "uploaded_pending",
                "analysis_id": analysis_id,
            }

        refreshed = _resume_pending_analysis(
            cached_now,
            sha256,
            force_refresh=True,
        )
        if str(refreshed.get("status") or "") != "uploaded_pending":
            return refreshed

    return pending


def refresh_file(file_path: str, sha256: Optional[str] = None) -> Dict[str, Any]:
    """Força uma consulta de atualização sem aguardar em loop.

    Útil para endpoints do site que fazem polling.
    """
    return scan_file(
        file_path=file_path,
        sha256=sha256,
        force_refresh=True,
        wait_for_completion=False,
    )
