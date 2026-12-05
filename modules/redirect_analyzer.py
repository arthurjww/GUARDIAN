from __future__ import annotations

import ipaddress
import os
import socket
from typing import Any
from urllib.parse import urljoin, urlparse

import requests

ENABLED = os.getenv("GUARDIAN_REDIRECT_ANALYSIS", "1") == "1"
MAX_HOPS = int(os.getenv("GUARDIAN_REDIRECT_MAX_HOPS", "6"))
TIMEOUT = float(os.getenv("GUARDIAN_REDIRECT_TIMEOUT", "5"))
USER_AGENT = os.getenv("GUARDIAN_HTTP_USER_AGENT", "GuardianAI/1.0 RedirectAnalyzer")


def _host_is_safe(hostname: str) -> bool:
    if not hostname:
        return False
    try:
        infos = socket.getaddrinfo(hostname, None)
    except Exception:
        return False
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except Exception:
            return False
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        ):
            return False
    return True


def _domain(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def analyze_redirect_chain(url: str) -> dict[str, Any]:
    if not ENABLED:
        return {
            "available": False,
            "reason": "disabled",
            "url": url,
            "chain": [],
            "findings": [],
        }

    current = url if "://" in url else "https://" + url
    chain: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    original_domain = _domain(current)
    completed = False
    reason = None

    for hop in range(MAX_HOPS + 1):
        parsed = urlparse(current)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            findings.append(
                {
                    "label": "Redirecionamento inválido",
                    "risk": 0.7,
                    "confidence": 0.75,
                    "description": "A cadeia chegou a uma URL inválida.",
                    "value": current,
                }
            )
            reason = "invalid_url"
            break
        if not _host_is_safe(parsed.hostname):
            reason = "unsafe_or_unresolvable_host"
            break

        try:
            response = requests.get(
                current,
                headers={"User-Agent": USER_AGENT},
                timeout=TIMEOUT,
                allow_redirects=False,
                stream=True,
            )
        except Exception as exc:
            chain.append({"hop": hop, "url": current, "error": "request_failed"})
            reason = "request_failed"
            break

        location = response.headers.get("Location")
        chain.append(
            {
                "hop": hop,
                "url": current,
                "status_code": response.status_code,
                "domain": parsed.hostname.lower(),
                "location": location,
            }
        )
        response.close()

        if response.status_code not in {301, 302, 303, 307, 308} or not location:
            completed = True
            break
        current = urljoin(current, location)
    else:
        findings.append(
            {
                "label": "Muitos redirecionamentos",
                "risk": 0.8,
                "confidence": 0.72,
                "description": "A cadeia excedeu o limite configurado de redirecionamentos.",
                "value": str(MAX_HOPS),
            }
        )

    final_url = chain[-1].get("url") if chain else current
    final_domain = _domain(str(final_url))
    redirect_count = max(0, len(chain) - 1)

    if redirect_count >= 2:
        findings.append(
            {
                "label": "Cadeia de redirecionamentos",
                "risk": min(1.1, 0.25 * redirect_count),
                "confidence": 0.65,
                "description": f"O link passou por {redirect_count} redirecionamentos antes do destino final.",
                "value": final_domain,
            }
        )
    if original_domain and final_domain and original_domain != final_domain:
        findings.append(
            {
                "label": "Destino final em outro domínio",
                "risk": 0.9,
                "confidence": 0.78,
                "description": "O domínio apresentado inicialmente é diferente do destino final.",
                "value": f"{original_domain} → {final_domain}",
            }
        )

    return {
        "available": True,
        "completed": completed,
        "reason": reason,
        "url": url,
        "original_domain": original_domain,
        "final_url": final_url,
        "final_domain": final_domain,
        "redirect_count": redirect_count,
        "chain": chain,
        "findings": findings,
    }


def analyze_redirects(urls: list[str]) -> dict[str, Any]:
    results = [analyze_redirect_chain(url) for url in urls[:10]]
    return {
        "available": ENABLED,
        "results": results,
        "findings": [
            finding for result in results for finding in result.get("findings", [])
        ],
    }
