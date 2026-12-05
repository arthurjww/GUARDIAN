from __future__ import annotations

import bz2
import gzip
import lzma
import os
import tarfile
import tempfile
import zipfile
from pathlib import Path
from typing import Callable, Iterable

from .config import AntivirusConfig
from .models import Finding, ScanBudget, ScanResult
from .utils import clean_display_name, copy_limited, safe_member_name


ARCHIVE_TYPES = {"zip", "7z", "rar", "gzip", "bzip2", "xz"}


def _budget_check(config: AntivirusConfig, budget: ScanBudget, member_size: int) -> str | None:
    if budget.files_seen >= config.max_archive_files:
        return "archive_file_count_limit"
    if member_size > config.max_archive_member_bytes:
        return "archive_member_size_limit"
    if budget.expanded_bytes + member_size > config.max_total_expanded_bytes:
        return "archive_total_expanded_limit"
    return None


def _scan_stream_member(
    *,
    name: str,
    source,
    declared_size: int,
    config: AntivirusConfig,
    budget: ScanBudget,
    scan_child: Callable[[str, int, ScanBudget], ScanResult],
    depth: int,
) -> tuple[ScanResult | None, str | None]:
    if not safe_member_name(name):
        return None, "archive_path_traversal_blocked"
    reason = _budget_check(config, budget, declared_size)
    if reason:
        return None, reason
    suffix = Path(name).suffix
    fd, temp_path = tempfile.mkstemp(prefix="guardian_member_", suffix=suffix, dir=config.temp_dir)
    os.close(fd)
    try:
        with open(temp_path, "wb") as output:
            written = copy_limited(source, output, min(config.max_archive_member_bytes, config.max_total_expanded_bytes - budget.expanded_bytes))
        budget.files_seen += 1
        budget.expanded_bytes += written
        child = scan_child(temp_path, depth + 1, budget)
        child.filename = clean_display_name(name)
        return child, None
    except ValueError as exc:
        return None, str(exc)
    finally:
        try:
            os.remove(temp_path)
        except OSError:
            pass


def scan_zip(path: Path, config: AntivirusConfig, budget: ScanBudget, scan_child, depth: int):
    children = []
    limits = []
    info = {"format": "zip", "members": 0, "expanded_bytes": 0, "encrypted_members": 0}
    with zipfile.ZipFile(path) as archive:
        members = archive.infolist()
        info["members"] = len(members)
        if len(members) > config.max_archive_files:
            limits.append("archive_file_count_limit")
            members = members[:config.max_archive_files]
        for member in members:
            if member.is_dir():
                continue
            info["expanded_bytes"] += int(member.file_size)
            if member.flag_bits & 0x1:
                info["encrypted_members"] += 1
                continue
            if member.compress_size > 0 and member.file_size / max(1, member.compress_size) > config.max_compression_ratio:
                limits.append(f"compression_ratio_limit:{clean_display_name(member.filename)}")
                continue
            try:
                with archive.open(member, "r") as source:
                    child, reason = _scan_stream_member(
                        name=member.filename, source=source, declared_size=int(member.file_size), config=config,
                        budget=budget, scan_child=scan_child, depth=depth,
                    )
                if child:
                    children.append(child)
                if reason:
                    limits.append(reason)
            except RuntimeError:
                info["encrypted_members"] += 1
    findings = []
    if info["encrypted_members"]:
        findings.append(Finding(
            engine="archive",
            label="Conteúdo compactado protegido por senha",
            risk=0.8,
            confidence=0.62,
            description="Parte do conteúdo não pôde ser inspecionada porque está criptografada/protegida por senha.",
            severity="low",
            value=str(info["encrypted_members"]),
            source="guardian_archive_analyzer",
        ))
    if any("compression_ratio_limit" in item for item in limits):
        findings.append(Finding(
            engine="archive",
            label="Taxa de compressão anormal",
            risk=2.0,
            confidence=0.82,
            description="O arquivo contém item com taxa de compressão acima do limite de segurança, característica compatível com decompression bomb.",
            severity="medium",
            source="guardian_archive_analyzer",
        ))
    return findings, info, children, limits


def scan_tar(path: Path, config: AntivirusConfig, budget: ScanBudget, scan_child, depth: int):
    children, limits = [], []
    info = {"format": "tar", "members": 0, "expanded_bytes": 0}
    with tarfile.open(path, "r:*") as archive:
        members = archive.getmembers()
        info["members"] = len(members)
        for member in members[:config.max_archive_files]:
            if not member.isfile():
                continue
            info["expanded_bytes"] += int(member.size)
            source = archive.extractfile(member)
            if source is None:
                continue
            with source:
                child, reason = _scan_stream_member(
                    name=member.name, source=source, declared_size=int(member.size), config=config,
                    budget=budget, scan_child=scan_child, depth=depth,
                )
            if child:
                children.append(child)
            if reason:
                limits.append(reason)
        if len(members) > config.max_archive_files:
            limits.append("archive_file_count_limit")
    return [], info, children, limits


def scan_single_stream(path: Path, kind: str, config: AntivirusConfig, budget: ScanBudget, scan_child, depth: int):
    opener = {"gzip": gzip.open, "bzip2": bz2.open, "xz": lzma.open}[kind]
    name = path.stem or f"expanded_{kind}"
    info = {"format": kind, "members": 1}
    with opener(path, "rb") as source:
        child, reason = _scan_stream_member(
            name=name, source=source, declared_size=0, config=config, budget=budget,
            scan_child=scan_child, depth=depth,
        )
    return [], info, [child] if child else [], [reason] if reason else []


def scan_optional_7z(path: Path, config: AntivirusConfig, budget: ScanBudget, scan_child, depth: int):
    try:
        import py7zr  # type: ignore
    except Exception as exc:
        return [], {"format": "7z", "available": False, "error": repr(exc)}, [], ["py7zr_unavailable"]
    children, limits = [], []
    info = {"format": "7z", "available": True, "members": 0}
    with tempfile.TemporaryDirectory(prefix="guardian_7z_", dir=config.temp_dir) as tmp:
        with py7zr.SevenZipFile(path, mode="r") as archive:
            names = archive.getnames()
            info["members"] = len(names)
            safe_names = [n for n in names[:config.max_archive_files] if safe_member_name(n)]
            if len(safe_names) != min(len(names), config.max_archive_files):
                limits.append("archive_path_traversal_blocked")
            archive.extract(path=tmp, targets=safe_names)
        root = Path(tmp).resolve()
        for item in root.rglob("*"):
            if not item.is_file():
                continue
            resolved = item.resolve()
            if root not in resolved.parents:
                limits.append("archive_path_traversal_blocked")
                continue
            size = item.stat().st_size
            reason = _budget_check(config, budget, size)
            if reason:
                limits.append(reason)
                continue
            budget.files_seen += 1
            budget.expanded_bytes += size
            child = scan_child(str(item), depth + 1, budget)
            child.filename = item.relative_to(root).as_posix()
            children.append(child)
    return [], info, children, limits


def scan_optional_rar(path: Path, config: AntivirusConfig, budget: ScanBudget, scan_child, depth: int):
    try:
        import rarfile  # type: ignore
    except Exception as exc:
        return [], {"format": "rar", "available": False, "error": repr(exc)}, [], ["rarfile_unavailable"]
    children, limits = [], []
    info = {"format": "rar", "available": True, "members": 0, "encrypted_members": 0}
    with rarfile.RarFile(path) as archive:
        members = archive.infolist()
        info["members"] = len(members)
        for member in members[:config.max_archive_files]:
            if member.isdir():
                continue
            name = member.filename
            if not safe_member_name(name):
                limits.append("archive_path_traversal_blocked")
                continue
            try:
                with archive.open(member) as source:
                    child, reason = _scan_stream_member(
                        name=name, source=source, declared_size=int(member.file_size), config=config,
                        budget=budget, scan_child=scan_child, depth=depth,
                    )
                if child:
                    children.append(child)
                if reason:
                    limits.append(reason)
            except Exception as exc:
                if "password" in repr(exc).lower():
                    info["encrypted_members"] += 1
                else:
                    limits.append("rar_member_error")
    return [], info, children, limits


def analyze_archive(path: str | Path, kind: str, config: AntivirusConfig, budget: ScanBudget, scan_child, depth: int):
    if depth >= config.max_archive_depth:
        return [], {"format": kind}, [], ["archive_depth_limit"]
    file_path = Path(path)
    if kind == "zip":
        return scan_zip(file_path, config, budget, scan_child, depth)
    if kind == "tar":
        return scan_tar(file_path, config, budget, scan_child, depth)
    if kind in {"gzip", "bzip2", "xz"}:
        # .tar.gz normalmente é reconhecido pelo tarfile mesmo com magic gzip.
        try:
            if tarfile.is_tarfile(file_path):
                return scan_tar(file_path, config, budget, scan_child, depth)
        except Exception:
            pass
        return scan_single_stream(file_path, kind, config, budget, scan_child, depth)
    if kind == "7z":
        return scan_optional_7z(file_path, config, budget, scan_child, depth)
    if kind == "rar":
        return scan_optional_rar(file_path, config, budget, scan_child, depth)
    return [], {"format": kind}, [], []
