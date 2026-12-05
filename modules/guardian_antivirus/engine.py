from __future__ import annotations

import tarfile
from pathlib import Path

from .archive_analyzer import analyze_archive
from .config import AntivirusConfig
from .hash_engine import scan_hashes
from .models import Finding, ScanBudget, ScanResult
from .scoring import score_findings
from .static_engine import analyze_static
from .type_detector import detect_type
from .utils import file_hashes
from .yara_engine import YaraEngine


ARCHIVE_KINDS = {"zip", "7z", "rar", "gzip", "bzip2", "xz"}


class GuardianAntivirus:
    def __init__(self, config: AntivirusConfig | None = None):
        self.config = config or AntivirusConfig()
        self.config.ensure_dirs()
        self.yara = YaraEngine(self.config.rules_dir, self.config.yara_timeout_seconds)

    def scan(self, file_path: str | Path) -> dict:
        budget = ScanBudget(files_seen=1, expanded_bytes=0)
        result = self._scan(file_path, depth=0, budget=budget)
        payload = result.to_dict()
        payload["engine"] = "guardian_antivirus"
        payload["budget"] = {"files_seen": budget.files_seen, "expanded_bytes": budget.expanded_bytes}
        return payload

    def _scan(self, file_path: str | Path, depth: int, budget: ScanBudget) -> ScanResult:
        path = Path(file_path)
        if not path.exists() or not path.is_file():
            return ScanResult(
                filename=path.name or "arquivo", path=str(path), detected_type="missing", mime_hint="",
                size_bytes=0, hashes={}, score=0.0, confidence=0.35, verdict="error", verdict_label="Arquivo não encontrado",
                errors=["file_missing"],
            )

        size = path.stat().st_size
        if size > self.config.max_file_bytes and depth == 0:
            return ScanResult(
                filename=path.name, path=str(path), detected_type="too_large", mime_hint="",
                size_bytes=size, hashes={}, score=0.0, confidence=0.35, verdict="error",
                verdict_label="Arquivo acima do limite de análise", limits_triggered=["max_file_bytes"],
            )

        hashes = file_hashes(path)
        type_info = detect_type(path)
        kind = str(type_info["detected_type"])
        findings: list[Finding] = []
        errors: list[str] = []
        known = None
        yara_matches = []
        static = {}
        archive = {}
        children: list[ScanResult] = []
        limits: list[str] = []

        if self.config.enable_hash_db:
            try:
                items, known = scan_hashes(self.config.signature_db, hashes)
                findings.extend(items)
            except Exception as exc:
                errors.append(f"hash_engine: {exc!r}")

        if self.config.enable_yara:
            items, yara_matches, yara_errors = self.yara.scan(path)
            findings.extend(items)
            errors.extend(yara_errors)

        if self.config.enable_static:
            try:
                items, static = analyze_static(path, type_info, self.config.max_text_bytes)
                findings.extend(items)
            except Exception as exc:
                errors.append(f"static_engine: {exc!r}")

        # TAR pode começar como gzip/xz/bzip2; tarfile detecta o container real.
        archive_kind = kind
        if kind == "unknown":
            try:
                if tarfile.is_tarfile(path):
                    archive_kind = "tar"
            except Exception:
                pass
        if self.config.enable_archives and archive_kind in ARCHIVE_KINDS | {"tar"}:
            try:
                items, archive, children, limits = analyze_archive(
                    path, archive_kind, self.config, budget, self._scan, depth,
                )
                findings.extend(items)
                # Propaga uma evidência resumida do pior filho para o container.
                if children:
                    worst = max(children, key=lambda item: item.score)
                    if worst.score >= 5.0:
                        findings.append(Finding(
                            engine="archive",
                            label="Conteúdo interno de alto risco",
                            risk=min(6.0, worst.score * 0.65),
                            confidence=max(0.75, worst.confidence),
                            description="Um arquivo dentro do pacote compactado apresentou risco relevante. O container herda o risco do conteúdo interno.",
                            severity="critical" if worst.score >= 7.5 else "high",
                            value=f"{worst.filename}: {worst.score}/10",
                            source="guardian_archive_analyzer",
                        ))
            except Exception as exc:
                errors.append(f"archive_engine: {exc!r}")

        if any(item.startswith("archive_path_traversal_blocked") for item in limits):
            findings.append(Finding(
                engine="archive",
                label="Caminho perigoso bloqueado no compactado",
                risk=2.0,
                confidence=0.92,
                description="O pacote contém nome de arquivo tentando escapar do diretório temporário. A extração foi bloqueada.",
                severity="medium",
                source="guardian_archive_analyzer",
            ))
        if any(item in {"archive_total_expanded_limit", "archive_file_count_limit", "expanded_size_limit"} for item in limits):
            findings.append(Finding(
                engine="archive",
                label="Limite de segurança de descompactação atingido",
                risk=1.4,
                confidence=0.75,
                description="A análise interrompeu parte da expansão para proteger o servidor contra arquivos excessivamente grandes ou decompression bombs.",
                severity="medium",
                source="guardian_archive_analyzer",
            ))

        score, confidence, verdict, verdict_label = score_findings(findings, children)
        return ScanResult(
            filename=path.name,
            path=str(path),
            detected_type=kind,
            mime_hint=str(type_info.get("mime_hint") or ""),
            size_bytes=size,
            hashes=hashes,
            score=score,
            confidence=confidence,
            verdict=verdict,
            verdict_label=verdict_label,
            findings=findings,
            yara_matches=yara_matches,
            known_signature=known,
            static={"type": type_info, **(static or {})},
            archive=archive,
            children=children,
            errors=errors,
            limits_triggered=sorted(set(limits)),
        )


def scan_file(file_path: str | Path, config: AntivirusConfig | None = None) -> dict:
    return GuardianAntivirus(config=config).scan(file_path)
