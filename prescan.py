#!/usr/bin/env python3

import os
import traceback
from copy import deepcopy
from pathlib import Path

import config
from scanner.clam_scanner import ClamScanner
from scanner.yara_scanner import YaraScanner
try:
    from scanner.linux_scanner import LinuxMalwareScanner
except Exception:
    LinuxMalwareScanner = None


SYSTEM_PATHS = {
    "/",
    "/boot",
    "/boot/firmware",
    "/home",
    "/var",
    "/tmp",
}


class PrescanLogger:
    """Small logger adapter for scanners used during read-only pre-scan."""

    def info(self, message: str):
        print(f"[PRESCAN] {message}")

    def warning(self, message: str):
        print(f"[PRESCAN][WARN] {message}")

    def error(self, message: str):
        print(f"[PRESCAN][ERROR] {message}")


def should_skip_path(path: str) -> bool:
    parts = Path(path).parts

    for excluded in config.EXCLUDE_DIRS:
        if excluded in parts:
            return True

    name = os.path.basename(path)
    for prefix in config.EXCLUDE_PREFIXES:
        if name.startswith(prefix):
            return True

    return False


def is_safe_source(source_mount: str) -> bool:
    source = os.path.abspath(source_mount)
    if source in SYSTEM_PATHS:
        return False
    for system_path in SYSTEM_PATHS - {"/"}:
        if source.startswith(system_path + os.sep):
            return False
    return source.startswith("/media/") or source in {"/mnt/source", "/mnt/destination"}


def _is_inside(path: str | None, parent: str | None) -> bool:
    if not path or not parent:
        return False
    try:
        return os.path.commonpath([os.path.abspath(path), os.path.abspath(parent)]) == os.path.abspath(parent)
    except ValueError:
        return False


def iter_files(source_mount: str, destination_mount: str | None = None):
    destination_inside_source = _is_inside(destination_mount, source_mount)

    for root, dirs, files in os.walk(source_mount):
        kept_dirs = []
        for dirname in dirs:
            dirpath = os.path.join(root, dirname)
            if dirname in config.EXCLUDE_DIRS:
                continue
            if destination_inside_source and _is_inside(dirpath, destination_mount):
                continue
            kept_dirs.append(dirname)
        dirs[:] = kept_dirs

        for filename in files:
            path = os.path.join(root, filename)

            if should_skip_path(path):
                continue
            if destination_inside_source and _is_inside(path, destination_mount):
                continue

            yield path


def empty_report(source_mount: str | None = None, error: str | None = None):
    return {
        "source": source_mount,
        "summary": {
            "total": 0,
            "threats": 0,
            "suspicious": 0,
            "clean": 0,
            "blocked": 0,
        },
        "threats": [],
        "suspicious": [],
        "clean": [],
        "blocked": [],
        "error": error,
    }


def _add_item(report: dict, bucket: str, rel: str, path: str, layer: str, reason: str):
    status_map = {
        "threats": "threat",
        "suspicious": "suspicious",
        "clean": "clean",
        "blocked": "blocked",
    }
    status = status_map.get(bucket, bucket)
    item = {
        "file": rel,
        "path": path,
        "status": status,
        "layer": layer,
        "reason": reason,
    }
    report[bucket].append(item)
    report["summary"][bucket] += 1
    return item


def _normalize_yara_reason(matches) -> str:
    reasons = []
    for match in matches or []:
        if isinstance(match, dict):
            rule = match.get("rule") or match.get("name") or str(match)
            severity = match.get("severity")
            reasons.append(f"{rule} ({severity})" if severity else str(rule))
        else:
            reasons.append(getattr(match, "rule", str(match)))
    return ", ".join(reasons[:5]) if reasons else "YARA match"


def _has_high_yara_match(matches) -> bool:
    high = {"critical", "high", "malware", "ransomware", "trojan", "worm",
            "rootkit", "backdoor", "exploit", "rat"}
    for match in matches or []:
        if isinstance(match, dict):
            severity = str(match.get("severity", "")).lower()
            tags = {str(tag).lower() for tag in match.get("tags", [])}
            if severity in high or tags.intersection(high):
                return True
    return False


def run_prescan(source_mount: str, destination_mount: str | None = None, emit=None, on_update=None):
    """
    Pre-scan only.
    Does NOT copy files.
    Does NOT CDR/sanitize files.
    Produces a categorized report.
    """

    source_mount = os.path.abspath(source_mount)
    if not os.path.isdir(source_mount):
        raise FileNotFoundError(f"Source mount not found: {source_mount}")
    if not is_safe_source(source_mount):
        raise ValueError(f"Refusing to pre-scan unsafe source path: {source_mount}")

    files = list(iter_files(source_mount, destination_mount))
    total = len(files)

    report = empty_report(source_mount)
    report["summary"]["total"] = total

    if emit:
        emit({
            "event": "status",
            "state": "prescanning",
            "message": f"Pre-scanning {total} files...",
            "summary": report["summary"],
        })
    if on_update:
        on_update(deepcopy(report))

    if total == 0:
        if emit:
            emit({
                "event": "status",
                "state": "prescan_done",
                "message": "Pre-scan complete",
                "summary": report["summary"],
            })
        return report

    logger = None
    clam = None
    yara = None
    linux = None
    linux_ready = False

    def get_logger():
        nonlocal logger
        if logger is None:
            logger = PrescanLogger()
        return logger

    def get_clam():
        nonlocal clam
        if clam is None:
            clam = ClamScanner(get_logger())
        return clam

    def get_yara():
        nonlocal yara
        if yara is None:
            yara = YaraScanner(get_logger())
        return yara

    def get_linux():
        nonlocal linux, linux_ready
        if linux_ready:
            return linux
        linux_ready = True
        if LinuxMalwareScanner is not None:
            try:
                linux = LinuxMalwareScanner(get_logger())
            except Exception as exc:
                get_logger().warning(f"Linux scanner disabled for pre-scan: {exc}")
        return linux

    for index, path in enumerate(files, start=1):
        ext = os.path.splitext(path)[1].lower()
        rel = os.path.relpath(path, source_mount)

        if emit:
            emit({
                "event": "progress",
                "percent": int(index * 100 / total) if total else 100,
                "current": index,
                "total": total,
                "file": rel,
                "state": "prescanning",
            })

        # Policy block
        if ext in config.BLOCKED_EXTENSIONS:
            _add_item(report, "blocked", rel, path, "policy",
                      f"Extension {ext} is blocked by policy")
            if on_update:
                on_update(deepcopy(report))
            continue

        # Unknown extension block
        if config.BLOCK_UNKNOWN_EXTENSIONS and ext not in config.ALLOWED_EXTENSIONS:
            _add_item(report, "blocked", rel, path, "policy",
                      f"Unknown/disallowed extension {ext or '[none]'}")
            if on_update:
                on_update(deepcopy(report))
            continue

        # ClamAV scan
        clam_clean, clam_threat = get_clam().scan_file(path)
        if not clam_clean:
            _add_item(report, "threats", rel, path, "clamav",
                      clam_threat or "ClamAV detection")
            if on_update:
                on_update(deepcopy(report))
            continue

        # Linux-specific heuristics are best-effort and must not crash pre-scan.
        linux_scanner = get_linux()
        if linux_scanner:
            try:
                linux_clean, linux_category, linux_indicators = linux_scanner.scan_file(path)
                if not linux_clean:
                    reason = linux_category or "Linux malware indicator"
                    if linux_indicators:
                        reason = f"{reason}: {'; '.join(linux_indicators[:5])}"
                    _add_item(report, "threats", rel, path, "linux_scanner", reason)
                    if on_update:
                        on_update(deepcopy(report))
                    continue
                if linux_indicators:
                    _add_item(report, "suspicious", rel, path, "linux_scanner",
                              "; ".join(linux_indicators[:5]))
                    if on_update:
                        on_update(deepcopy(report))
                    continue
            except Exception:
                get_logger().warning(f"Linux scanner failed on {path}:\n{traceback.format_exc()}")

        # YARA scan
        yara_clean, yara_matches = get_yara().scan_file(path)
        if yara_matches:
            bucket = "threats" if (not yara_clean or _has_high_yara_match(yara_matches)) else "suspicious"
            _add_item(report, bucket, rel, path, "yara", _normalize_yara_reason(yara_matches))
            if on_update:
                on_update(deepcopy(report))
            continue

        _add_item(report, "clean", rel, path, "prescan", "No detection")
        if on_update:
            on_update(deepcopy(report))

    if emit:
        emit({
            "event": "status",
            "state": "prescan_done",
            "message": "Pre-scan complete",
            "summary": report["summary"],
        })

    return report
