from __future__ import annotations

import hashlib
import threading
from pathlib import Path
from typing import Any, Iterable

from .models import Finding


SEVERITY_RISK: dict[str, tuple[float, float]] = {
    "critical": (8.8, 0.98),
    "high": (5.0, 0.92),
    "medium": (2.3, 0.78),
    "low": (0.8, 0.60),
    "info": (0.2, 0.50),
}

SEVERITY_ALIASES = {
    "crit": "critical",
    "critical": "critical",
    "grave": "critical",
    "high": "high",
    "alto": "high",
    "medium": "medium",
    "med": "medium",
    "moderate": "medium",
    "medio": "medium",
    "médio": "medium",
    "low": "low",
    "baixo": "low",
    "info": "info",
    "informational": "info",
}

# Externals disponíveis para regras próprias/comunitárias. Elas precisam existir
# durante a compilação para que uma regra possa referenciá-las.
COMPILE_EXTERNALS: dict[str, Any] = {
    "filename": "",
    "filepath": "",
    "extension": "",
    "file_size_bytes": 0,
}


class YaraEngine:
    """
    Motor YARA do Guardian Antivirus.

    Objetivos:
    - não derrubar todo o YARA por causa de um único arquivo de regras inválido;
    - recarregar automaticamente quando regras .yar/.yara forem alteradas;
    - aceitar metadados mais tolerantes (confidence=84, "84%", "0.84", etc.);
    - manter a saída JSON-safe;
    - preservar compatibilidade com ``Finding`` e ``GuardianAntivirus``.
    """

    def __init__(
        self,
        rules_dir: str | Path,
        timeout_seconds: int = 10,
        *,
        auto_reload: bool = True,
        max_matches: int = 200,
        max_strings_per_match: int = 50,
        max_preview_bytes: int = 96,
    ) -> None:
        self.rules_dir = Path(rules_dir).expanduser().resolve()
        self.timeout_seconds = max(1, int(timeout_seconds))
        self.auto_reload = bool(auto_reload)
        self.max_matches = max(1, int(max_matches))
        self.max_strings_per_match = max(0, int(max_strings_per_match))
        self.max_preview_bytes = max(0, int(max_preview_bytes))

        self._compiled: Any | None = None
        self._fingerprint: tuple[tuple[str, int, int], ...] | None = None
        self._yara_module: Any | None = None
        self._lock = threading.RLock()

        self.error: str | None = None
        self.compile_errors: list[dict[str, str]] = []
        self.loaded_files: list[str] = []

    # ==========================================================
    # Descoberta / reload
    # ==========================================================

    def _rule_paths(self) -> list[Path]:
        """Lista apenas regras ativas. Arquivos *.disabled são ignorados."""
        if not self.rules_dir.exists():
            return []

        paths = {
            path.resolve()
            for pattern in ("*.yar", "*.yara")
            for path in self.rules_dir.rglob(pattern)
            if path.is_file()
        }
        return sorted(paths, key=lambda value: str(value).lower())

    def _rules_fingerprint(
        self,
        paths: Iterable[Path] | None = None,
    ) -> tuple[tuple[str, int, int], ...]:
        paths = list(paths if paths is not None else self._rule_paths())
        items: list[tuple[str, int, int]] = []

        for path in paths:
            try:
                stat = path.stat()
                try:
                    relative = path.relative_to(self.rules_dir).as_posix()
                except ValueError:
                    relative = str(path)
                items.append((relative, int(stat.st_mtime_ns), int(stat.st_size)))
            except OSError:
                # Se um arquivo desaparecer durante o fingerprint, a próxima
                # chamada fará um novo reload.
                continue

        return tuple(items)

    @staticmethod
    def _namespace(index: int, path: Path) -> str:
        digest = hashlib.sha1(str(path).encode("utf-8", errors="ignore")).hexdigest()[:10]
        return f"guardian_{index:04d}_{digest}"

    def reload(self) -> bool:
        """Força recompilação. Retorna True quando pelo menos uma regra é carregada."""
        with self._lock:
            self._compiled = None
            self._fingerprint = None
            self.error = None
            self.compile_errors = []
            self.loaded_files = []
            return self._load(force=True) is not None

    def _import_yara(self) -> Any | None:
        if self._yara_module is not None:
            return self._yara_module

        try:
            import yara  # type: ignore
        except Exception as exc:
            self.error = f"yara-python indisponível: {exc!r}"
            return None

        self._yara_module = yara
        return yara

    def _load(self, *, force: bool = False) -> Any | None:
        yara = self._import_yara()
        if yara is None:
            return None

        paths = self._rule_paths()
        fingerprint = self._rules_fingerprint(paths)

        if (
            not force
            and self._compiled is not None
            and (
                not self.auto_reload
                or fingerprint == self._fingerprint
            )
        ):
            return self._compiled

        with self._lock:
            # Outro thread pode ter recarregado enquanto esperávamos o lock.
            paths = self._rule_paths()
            fingerprint = self._rules_fingerprint(paths)
            if (
                not force
                and self._compiled is not None
                and (
                    not self.auto_reload
                    or fingerprint == self._fingerprint
                )
            ):
                return self._compiled

            self.error = None
            self.compile_errors = []
            self.loaded_files = []

            if not paths:
                self._compiled = None
                self._fingerprint = fingerprint
                self.error = f"Nenhuma regra YARA ativa encontrada em {self.rules_dir}."
                return None

            # Validação individual: uma regra quebrada não derruba as demais.
            valid_paths: list[Path] = []
            for path in paths:
                try:
                    yara.compile(
                        filepath=str(path),
                        externals=dict(COMPILE_EXTERNALS),
                    )
                    valid_paths.append(path)
                except Exception as exc:
                    try:
                        relative = path.relative_to(self.rules_dir).as_posix()
                    except ValueError:
                        relative = str(path)
                    self.compile_errors.append(
                        {
                            "file": relative,
                            "error": str(exc),
                        }
                    )

            if not valid_paths:
                self._compiled = None
                self._fingerprint = fingerprint
                first = self.compile_errors[0]["error"] if self.compile_errors else "erro desconhecido"
                self.error = (
                    "Nenhum arquivo YARA válido pôde ser compilado. "
                    f"Primeiro erro: {first}"
                )
                return None

            filepaths = {
                self._namespace(index, path): str(path)
                for index, path in enumerate(valid_paths)
            }

            try:
                self._compiled = yara.compile(
                    filepaths=filepaths,
                    externals=dict(COMPILE_EXTERNALS),
                )
            except Exception as exc:
                # É raro chegar aqui porque todos os arquivos foram validados
                # separadamente. Se acontecer (ex.: colisão entre regras),
                # reportamos sem reaproveitar um objeto compilado antigo.
                self._compiled = None
                self._fingerprint = fingerprint
                self.error = f"Falha compilando conjunto YARA: {exc!r}"
                return None

            self.loaded_files = [
                path.relative_to(self.rules_dir).as_posix()
                if self.rules_dir in path.parents
                else str(path)
                for path in valid_paths
            ]
            self._fingerprint = fingerprint
            return self._compiled

    # ==========================================================
    # Metadados
    # ==========================================================

    @staticmethod
    def _normalize_severity(value: Any) -> str:
        text = str(value or "medium").strip().lower()
        return SEVERITY_ALIASES.get(text, "medium")

    @staticmethod
    def _number(value: Any) -> float | None:
        if value is None or isinstance(value, bool):
            return None
        try:
            text = str(value).strip().replace(",", ".")
            if text.endswith("%"):
                text = text[:-1].strip()
            return float(text)
        except (TypeError, ValueError):
            return None

    @classmethod
    def _confidence(cls, value: Any, default: float) -> float:
        number = cls._number(value)
        if number is None:
            return default

        # Aceita 0.84, 84 e "84%".
        if number > 1.0:
            number /= 100.0

        return max(0.0, min(1.0, number))

    @classmethod
    def _risk(cls, value: Any, default: float) -> float:
        number = cls._number(value)
        if number is None:
            return default

        # Risk do Guardian é 0..10. Permite também risk=85 como 8.5.
        if number > 10.0 and number <= 100.0:
            number /= 10.0

        return max(0.0, min(10.0, number))

    @staticmethod
    def _meta_text(meta: dict[str, Any], *keys: str, default: str = "") -> str:
        for key in keys:
            value = meta.get(key)
            if value is not None and str(value).strip():
                return str(value).strip()
        return default

    # ==========================================================
    # Serialização segura dos matches
    # ==========================================================

    def _preview_bytes(self, data: Any) -> str | None:
        if data is None or self.max_preview_bytes <= 0:
            return None

        if isinstance(data, str):
            raw = data.encode("utf-8", errors="replace")
        elif isinstance(data, (bytes, bytearray, memoryview)):
            raw = bytes(data)
        else:
            raw = str(data).encode("utf-8", errors="replace")

        raw = raw[: self.max_preview_bytes]
        # Evita despejar binário cru no JSON/HTML.
        printable = "".join(
            chr(byte) if 32 <= byte <= 126 else "."
            for byte in raw
        )
        return printable

    def _serialize_match_strings(self, match: Any) -> list[dict[str, Any]]:
        if self.max_strings_per_match <= 0:
            return []

        output: list[dict[str, Any]] = []
        strings = list(getattr(match, "strings", []) or [])

        for string_match in strings:
            if len(output) >= self.max_strings_per_match:
                break

            # yara-python moderno: StringMatch(identifier, instances=[...]).
            identifier = getattr(string_match, "identifier", None)
            instances = getattr(string_match, "instances", None)
            if identifier is not None and instances is not None:
                for instance in instances:
                    if len(output) >= self.max_strings_per_match:
                        break
                    output.append(
                        {
                            "identifier": str(identifier),
                            "offset": int(getattr(instance, "offset", 0) or 0),
                            "length": int(
                                getattr(instance, "matched_length", 0)
                                or len(getattr(instance, "matched_data", b"") or b"")
                            ),
                            "preview": self._preview_bytes(
                                getattr(instance, "matched_data", None)
                            ),
                            "xor_key": getattr(instance, "xor_key", None),
                        }
                    )
                continue

            # Compatibilidade com versões antigas: (offset, identifier, data).
            if isinstance(string_match, tuple) and len(string_match) >= 3:
                offset, old_identifier, data = string_match[:3]
                try:
                    length = len(data)
                except Exception:
                    length = 0
                output.append(
                    {
                        "identifier": str(old_identifier),
                        "offset": int(offset or 0),
                        "length": int(length),
                        "preview": self._preview_bytes(data),
                        "xor_key": None,
                    }
                )
                continue

            output.append(
                {
                    "identifier": str(identifier or "?"),
                    "offset": 0,
                    "length": 0,
                    "preview": None,
                    "xor_key": None,
                }
            )

        return output

    @staticmethod
    def _json_safe_meta(meta: dict[str, Any]) -> dict[str, Any]:
        safe: dict[str, Any] = {}
        for key, value in meta.items():
            key = str(key)
            if value is None or isinstance(value, (str, int, float, bool)):
                safe[key] = value
            elif isinstance(value, bytes):
                safe[key] = value.decode("utf-8", errors="replace")
            else:
                safe[key] = str(value)
        return safe

    # ==========================================================
    # Scan
    # ==========================================================

    def scan(
        self,
        file_path: str | Path,
    ) -> tuple[list[Finding], list[dict[str, Any]], list[str]]:
        path = Path(file_path)

        if not path.exists() or not path.is_file():
            return [], [], [f"YARA: arquivo não encontrado: {path}"]

        rules = self._load()
        if rules is None:
            errors = [self.error] if self.error else []
            errors.extend(
                f"Regra YARA ignorada ({item['file']}): {item['error']}"
                for item in self.compile_errors[:10]
            )
            return [], [], errors

        externals = {
            "filename": path.name,
            "filepath": str(path.resolve()),
            "extension": path.suffix.lower().lstrip("."),
            "file_size_bytes": int(path.stat().st_size),
        }

        try:
            matches = rules.match(
                str(path),
                timeout=self.timeout_seconds,
                externals=externals,
            )
        except Exception as exc:
            if exc.__class__.__name__.lower() == "timeouterror":
                return [], [], [
                    f"YARA excedeu o timeout de {self.timeout_seconds}s em {path.name}."
                ]
            return [], [], [f"YARA scan falhou: {exc!r}"]

        findings: list[Finding] = []
        public_matches: list[dict[str, Any]] = []
        errors: list[str] = []

        # Regras inválidas não impedem o scan, mas ficam visíveis para o Admin/report.
        errors.extend(
            f"Regra YARA ignorada ({item['file']}): {item['error']}"
            for item in self.compile_errors[:10]
        )

        for match_index, match in enumerate(matches):
            if match_index >= self.max_matches:
                errors.append(
                    f"YARA retornou mais de {self.max_matches} matches; resultado truncado."
                )
                break

            raw_meta = dict(getattr(match, "meta", {}) or {})
            meta = self._json_safe_meta(raw_meta)

            severity = self._normalize_severity(meta.get("severity"))
            default_risk, default_confidence = SEVERITY_RISK[severity]

            risk = self._risk(
                meta.get("risk", meta.get("risk_score")),
                default_risk,
            )
            confidence = self._confidence(
                meta.get("confidence"),
                default_confidence,
            )

            description = self._meta_text(
                meta,
                "description",
                "desc",
                default="O arquivo correspondeu a uma regra YARA local.",
            )
            family = self._meta_text(
                meta,
                "family",
                "malware_family",
                "malware",
                "threat_name",
            )
            source = self._meta_text(
                meta,
                "source",
                "author",
                default="guardian_yara",
            )
            category = self._meta_text(meta, "category", "type")
            tags = [str(tag) for tag in (getattr(match, "tags", []) or [])]
            matched_strings = self._serialize_match_strings(match)

            rule_name = str(getattr(match, "rule", "unknown"))
            namespace = str(getattr(match, "namespace", ""))

            finding_meta = {
                key: value
                for key, value in meta.items()
                if key not in {"description", "desc"}
            }
            if tags:
                finding_meta["tags"] = tags
            if category:
                finding_meta["category"] = category
            finding_meta["namespace"] = namespace
            finding_meta["matched_strings"] = len(matched_strings)

            findings.append(
                Finding(
                    engine="yara",
                    label=f"YARA: {rule_name}",
                    risk=risk,
                    confidence=confidence,
                    description=description,
                    severity=severity,
                    value=family or category or None,
                    source=source,
                    rule=rule_name,
                    metadata=finding_meta,
                )
            )

            public_matches.append(
                {
                    "rule": rule_name,
                    "namespace": namespace,
                    "tags": tags,
                    "severity": severity,
                    "risk": round(risk, 3),
                    "confidence": round(confidence, 4),
                    "description": description,
                    "family": family or None,
                    "category": category or None,
                    "source": source,
                    "matched_strings": matched_strings,
                    "meta": meta,
                }
            )

        return findings, public_matches, errors

    # ==========================================================
    # Diagnóstico
    # ==========================================================

    def status(self) -> dict[str, Any]:
        """Retorna estado do engine sem executar um scan."""
        compiled = self._load()
        return {
            "available": self._yara_module is not None,
            "ready": compiled is not None,
            "rules_dir": str(self.rules_dir),
            "loaded_files": len(self.loaded_files),
            "loaded_rule_files": list(self.loaded_files),
            "compile_errors": list(self.compile_errors),
            "error": self.error,
            "timeout_seconds": self.timeout_seconds,
            "auto_reload": self.auto_reload,
        }
