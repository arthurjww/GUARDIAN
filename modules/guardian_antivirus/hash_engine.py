from __future__ import annotations

from .models import Finding
from .signature_db import lookup


def scan_hashes(db_path, hashes: dict[str, str]) -> tuple[list[Finding], dict | None]:
    match = lookup(db_path, hashes)
    if not match:
        return [], None
    name = str(match.get("malware_name") or "Malware conhecido")
    family = str(match.get("family") or "").strip()
    source = str(match.get("source") or "signature_db")
    value = name + (f" · {family}" if family else "")
    finding = Finding(
        engine="hash",
        label="Hash conhecido como malicioso",
        risk=10.0,
        confidence=max(0.9, min(1.0, float(match.get("confidence") or 1.0))),
        description="Uma impressão digital criptográfica do arquivo corresponde à base local de malware conhecido.",
        severity="critical",
        value=value,
        source=source,
        metadata={"hash_type": match.get("hash_type"), "matched_hash": match.get("hash")},
    )
    return [finding], match
