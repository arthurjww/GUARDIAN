from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Optional


@dataclass
class Finding:
    engine: str
    label: str
    risk: float
    confidence: float
    description: str
    severity: str = "info"
    value: Optional[str] = None
    source: str = "guardian_antivirus"
    rule: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def weighted_risk(self) -> float:
        return float(self.risk) * float(self.confidence)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["weighted_risk"] = round(self.weighted_risk, 3)
        return payload


@dataclass
class ScanBudget:
    files_seen: int = 0
    expanded_bytes: int = 0


@dataclass
class ScanResult:
    filename: str
    path: str
    detected_type: str
    mime_hint: str
    size_bytes: int
    hashes: dict[str, str]
    score: float
    confidence: float
    verdict: str
    verdict_label: str
    findings: list[Finding] = field(default_factory=list)
    yara_matches: list[dict[str, Any]] = field(default_factory=list)
    known_signature: Optional[dict[str, Any]] = None
    static: dict[str, Any] = field(default_factory=dict)
    archive: dict[str, Any] = field(default_factory=dict)
    children: list["ScanResult"] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    limits_triggered: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "path": self.path,
            "detected_type": self.detected_type,
            "mime_hint": self.mime_hint,
            "size_bytes": self.size_bytes,
            "hashes": self.hashes,
            "score": self.score,
            "confidence": self.confidence,
            "verdict": self.verdict,
            "verdict_label": self.verdict_label,
            "findings": [item.to_dict() for item in self.findings],
            "yara_matches": self.yara_matches,
            "known_signature": self.known_signature,
            "static": self.static,
            "archive": self.archive,
            "children": [child.to_dict() for child in self.children],
            "errors": self.errors,
            "limits_triggered": self.limits_triggered,
        }
