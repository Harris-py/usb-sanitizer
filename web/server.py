"""
Web Dashboard — Flask + Flask-SocketIO
Serves on http://192.168.4.1 over the Pi's WiFi hotspot.
Real-time updates via WebSocket.
"""

import json
import html
import os
import socket
import shutil
import threading
import traceback
from datetime import datetime
from pathlib import Path

from flask import Flask, render_template, jsonify, send_file, request
from flask_socketio import SocketIO, emit

import config
from ai_assessment import generate_ai_assessment, is_groq_api_key_configured
from logger import ScanLogger
from scanner.cdr_processor import CDRProcessor
from usb_monitor import list_usb_devices, get_device_by_id
import app_state
from prescan import empty_report, run_prescan, iter_files, is_safe_source


app = Flask(__name__, template_folder="/home/haris/usb_sanitizer/web/templates")
app.config["SECRET_KEY"] = config.SECRET_KEY
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

# Shared state — written by pipeline, read by web clients
_state = {
    "status":   "idle",      # idle | updating | scanning | prescanning | waiting_confirm | sanitizing | ai_generating | ai_done | clean | threats_found | error
    "message":  "Waiting for USB...",
    "progress": 0,
    "current_file": "",
    "summary":  {},
    "threats":  [],          # List of threat events this session
    "log_path": None,
}
_state_lock = threading.Lock()

_event_dispatcher = None
_usb_refresh_lock = threading.Lock()
_last_usb_ready_state = None
_last_usb_ready_msg = None
_auto_prescan_session_key = None
_auto_prescan_triggered = False

def set_event_dispatcher(dispatcher):
    global _event_dispatcher
    _event_dispatcher = dispatcher


def dispatch_status(state, message, summary=None):
    event = {
        "event": "status",
        "state": state,
        "message": message,
    }
    if summary is not None:
        event["summary"] = summary

    app_state.update_state(status=state, message=message)
    handle_pipeline_event(event)

    if _event_dispatcher:
        try:
            _event_dispatcher(event)
        except Exception as e:
            print(f"[WEB] Event dispatcher failed: {e}")


def _emit_event(event: dict):
    handle_pipeline_event(event)
    if _event_dispatcher:
        try:
            _event_dispatcher(event)
        except Exception as e:
            print(f"[WEB] Dispatcher failed: {e}")


def _device_by_id(devices: list[dict], device_id: str | None) -> dict | None:
    if not device_id:
        return None
    for d in devices:
        if d.get("id") == device_id or d.get("path") == device_id:
            return d
    return None


def _auto_source_candidate(devices: list[dict]) -> dict | None:
    for d in devices:
        if d.get("mountpoint") == config.SOURCE_AUTO_MOUNT:
            return d
    return devices[0] if devices else None


def _auto_dest_candidate(devices: list[dict], source: dict | None) -> dict | None:
    source_id = source.get("id") if source else None

    for d in devices:
        if d.get("id") == source_id:
            continue
        if d.get("mountpoint") == config.DEST_AUTO_MOUNT:
            return d

    for d in devices:
        if d.get("id") != source_id:
            return d
    return None


def _is_selection_present(selection: dict | None, devices: list[dict]) -> bool:
    if not selection:
        return False
    return _device_by_id(devices, selection.get("id")) is not None


def _annotate_role_hints(
    devices: list[dict],
    source: dict | None,
    destination: dict | None,
    source_mode: str | None,
    destination_mode: str | None,
) -> list[dict]:
    source_id = source.get("id") if source else None
    dest_id = destination.get("id") if destination else None
    source_tag = "manual_source" if source_mode == "manual" else "auto_source"
    dest_tag = "manual_destination" if destination_mode == "manual" else "auto_destination"

    annotated = []
    for dev in devices:
        item = dict(dev)
        hints = []
        role_hint = item.get("role_hint")
        if role_hint in {"auto_source", "auto_destination"}:
            hints.append(role_hint)
        if source_id and item.get("id") == source_id:
            hints.append(source_tag)
        if dest_id and item.get("id") == dest_id:
            hints.append(dest_tag)
        item["role_hints"] = hints
        annotated.append(item)
    return annotated


def _update_usb_readiness_status(source: dict | None, destination: dict | None):
    global _last_usb_ready_state, _last_usb_ready_msg

    current = app_state.get_state()
    if current.get("scan_running") or current.get("sanitize_running"):
        return

    devices = current.get("usb_devices") or []
    if destination and source:
        state = "ready_for_prescan"
        msg = "Ready for pre-scan"
    elif destination:
        state = "destination_mounted"
        msg = "Destination mounted"
    elif source:
        state = "source_mounted"
        msg = "Source mounted"
    elif devices:
        state = "usb_connected"
        msg = "USB connected"
    else:
        state = "idle"
        msg = "Waiting for USB devices..."

    if state == _last_usb_ready_state and msg == _last_usb_ready_msg:
        return

    _last_usb_ready_state = state
    _last_usb_ready_msg = msg
    dispatch_status(state, msg)


def _start_prescan_worker(source: dict, destination: dict | None):
    initial_report = empty_report(source.get("mountpoint"))
    app_state.update_state(
        scan_running=True,
        prescan_report=initial_report,
        sanitize_report=None,
        ai_report=None,
        last_error=None,
        status="prescanning",
        message="Pre-scan starting"
    )

    def worker():
        try:
            dest_mount = destination.get("mountpoint") if destination else None
            report = run_prescan(
                source["mountpoint"],
                destination_mount=dest_mount,
                emit=_emit_event,
                on_update=lambda report: app_state.update_state(prescan_report=report),
            )
            app_state.update_state(
                prescan_report=report,
                scan_running=False,
                last_error=None,
                status="waiting_confirm",
                message="Pre-scan complete — proceed to sanitize?"
            )
            _emit_event({
                "event": "status",
                "state": "waiting_confirm",
                "message": "Pre-scan complete — proceed to sanitize?",
                "summary": report.get("summary", {}),
            })
        except Exception as e:
            print("[WEB] Pre-scan worker failed")
            print(traceback.format_exc())
            report = empty_report(source.get("mountpoint"), error=str(e))
            app_state.update_state(
                prescan_report=report,
                scan_running=False,
                last_error=str(e),
                status="error",
                message=str(e)
            )
            _emit_event({
                "event": "status",
                "state": "error",
                "message": str(e)
            })

    threading.Thread(target=worker, daemon=True).start()


def _maybe_trigger_auto_prescan(source: dict | None, destination: dict | None):
    global _auto_prescan_session_key, _auto_prescan_triggered

    if not config.AUTO_PRESCAN_WHEN_READY:
        return
    if not source or not destination:
        return

    current = app_state.get_state()
    if current.get("scan_running") or current.get("sanitize_running"):
        return

    session_key = f"{source.get('id')}::{destination.get('id')}"
    if session_key != _auto_prescan_session_key:
        _auto_prescan_session_key = session_key
        _auto_prescan_triggered = False

    if _auto_prescan_triggered:
        return

    _auto_prescan_triggered = True
    _start_prescan_worker(source, destination)


def refresh_usb_state(trigger_events: bool = True) -> dict:
    global _auto_prescan_session_key, _auto_prescan_triggered

    with _usb_refresh_lock:
        devices = list_usb_devices()
        current = app_state.get_state()

        source = current.get("source")
        destination = current.get("destination")
        source_mode = current.get("source_selection_mode")
        destination_mode = current.get("destination_selection_mode")

        # Drop stale selections when device is unplugged.
        if source and not _is_selection_present(source, devices):
            source = None
            source_mode = None
        if destination and not _is_selection_present(destination, devices):
            destination = None
            destination_mode = None

        if config.AUTO_ASSIGN_USB_ROLES:
            source_locked = source_mode == "manual"
            destination_locked = destination_mode in {"manual", "manual_none"}

            if not source_locked and not source:
                source = _auto_source_candidate(devices)
                source_mode = "auto" if source else None

            if not destination_locked and not destination:
                destination = _auto_dest_candidate(devices, source)
                destination_mode = "auto" if destination else None

            if source and destination and source.get("id") == destination.get("id"):
                destination = None
                if destination_mode == "auto":
                    destination_mode = None

        suggested_source = None
        suggested_destination = None
        if not source and not config.AUTO_ASSIGN_USB_ROLES:
            candidate = _auto_source_candidate(devices)
            suggested_source = candidate.get("id") if candidate else None
        if (
            not destination
            and not config.AUTO_ASSIGN_USB_ROLES
            and destination_mode != "manual_none"
        ):
            candidate = _auto_dest_candidate(devices, source)
            suggested_destination = candidate.get("id") if candidate else None

        app_state.update_state(
            usb_devices=devices,
            source=source,
            destination=destination,
            source_selection_mode=source_mode,
            destination_selection_mode=destination_mode,
        )

        # Session reset when one side is missing/disconnected.
        if not source or not destination:
            _auto_prescan_session_key = None
            _auto_prescan_triggered = False

        annotated = _annotate_role_hints(devices, source, destination, source_mode, destination_mode)
        if trigger_events:
            _update_usb_readiness_status(source, destination)
            _maybe_trigger_auto_prescan(source, destination)

        return {
            "devices": annotated,
            "source": source,
            "destination": destination,
            "source_selection_mode": source_mode,
            "destination_selection_mode": destination_mode,
            "suggested_source": suggested_source,
            "suggested_destination": suggested_destination,
            "auto_assign_enabled": config.AUTO_ASSIGN_USB_ROLES,
            "auto_prescan_enabled": config.AUTO_PRESCAN_WHEN_READY,
        }


def _safe_int(value, default=0):
    try:
        return int(value)
    except Exception:
        return default


def _calc_risk(pre: dict | None, sanitize: dict | None) -> dict:
    pre_summary = (pre or {}).get("summary", {}) if isinstance(pre, dict) else {}
    san_summary = (sanitize or {}).get("summary", {}) if isinstance(sanitize, dict) else {}

    threats = _safe_int(pre_summary.get("threats")) + _safe_int(san_summary.get("skipped_threats"))
    suspicious = _safe_int(pre_summary.get("suspicious")) + _safe_int(san_summary.get("skipped_suspicious"))
    blocked = _safe_int(pre_summary.get("blocked")) + _safe_int(san_summary.get("skipped_blocked"))
    copied = _safe_int(san_summary.get("copied")) + _safe_int(san_summary.get("cdr_cleaned"))

    if threats > 0 or (copied == 0 and (suspicious > 0 or blocked > 0)):
        level = "HIGH"
        reason = "Threats found or no safe copies available"
    elif suspicious > 0 or blocked > 0:
        level = "MEDIUM"
        reason = "Suspicious or blocked files require review"
    else:
        level = "LOW"
        reason = "No threat/suspicious/blocked findings in current reports"

    return {
        "level": level,
        "reason": reason,
        "threats": threats,
        "suspicious": suspicious,
        "blocked": blocked,
        "copied": copied,
        "copied_indicator": "Files copied safely" if copied > 0 else "No files copied",
    }


def _count_yara_rules() -> int:
    total = 0
    for rule_dir in getattr(config, "YARA_RULES_DIRS", []):
        try:
            root = Path(rule_dir)
            if not root.exists():
                continue
            total += sum(1 for _ in root.rglob("*.yar"))
        except Exception:
            continue
    return total


def _get_last_update_timestamp() -> str | None:
    candidates = list(getattr(config, "YARA_RULES_DIRS", []))
    candidates.append(getattr(config, "FEEDS_DIR", ""))
    newest = 0.0
    for item in candidates:
        if not item:
            continue
        p = Path(item)
        if not p.exists():
            continue
        try:
            if p.is_file():
                newest = max(newest, p.stat().st_mtime)
            else:
                for f in p.rglob("*"):
                    try:
                        newest = max(newest, f.stat().st_mtime)
                    except OSError:
                        continue
        except Exception:
            continue
    if newest <= 0:
        return None
    return datetime.fromtimestamp(newest).isoformat(timespec="seconds")


def _read_cpu_temp_c() -> float | None:
    temp_path = Path("/sys/class/thermal/thermal_zone0/temp")
    if not temp_path.exists():
        return None
    try:
        raw = temp_path.read_text().strip()
        val = float(raw)
        if val > 1000:
            val = val / 1000.0
        return round(val, 1)
    except Exception:
        return None


def _internet_status() -> str:
    try:
        with socket.create_connection(("1.1.1.1", 53), timeout=0.4):
            return "online"
    except Exception:
        return "unknown"


def _build_system_health() -> dict:
    current = app_state.get_state()
    source = current.get("source")
    destination = current.get("destination")

    output_root = Path(config.LOCAL_OUTPUT_DIR)
    disk_total = disk_used = disk_free = None
    try:
        usage = shutil.disk_usage(output_root if output_root.exists() else "/")
        disk_total = round(usage.total / (1024 ** 3), 2)
        disk_used = round(usage.used / (1024 ** 3), 2)
        disk_free = round(usage.free / (1024 ** 3), 2)
    except Exception:
        pass

    cpu_temp = _read_cpu_temp_c()

    return {
        "dashboard_running": True,
        "service_state": "running",
        "clamav_socket_path": config.CLAMAV_SOCKET,
        "clamav_socket_exists": os.path.exists(config.CLAMAV_SOCKET),
        "source_selected": bool(source),
        "destination_selected": bool(destination),
        "destination_mode": "usb" if destination else "local_output",
        "source_mount": source.get("mountpoint") if source else None,
        "destination_mount": destination.get("mountpoint") if destination else None,
        "local_output_path": config.LOCAL_OUTPUT_DIR,
        "local_output_exists": output_root.exists(),
        "disk_total_gb": disk_total,
        "disk_used_gb": disk_used,
        "disk_free_gb": disk_free,
        "cpu_temp_c": cpu_temp,
        "internet_status": _internet_status(),
        "timestamp": datetime.now().isoformat(timespec="seconds"),
    }


def _build_intel_status() -> dict:
    clam_socket = os.path.exists(config.CLAMAV_SOCKET)
    yara_rules = _count_yara_rules()
    last_update = _get_last_update_timestamp()
    feed_dir = getattr(config, "FEEDS_DIR", "")

    return {
        "clamav": {
            "active": clam_socket,
            "status": "active" if clam_socket else "unknown",
            "socket": config.CLAMAV_SOCKET,
        },
        "yara": {
            "rule_count": yara_rules,
            "rule_dirs": getattr(config, "YARA_RULES_DIRS", []),
        },
        "feeds": {
            "enabled": getattr(config, "ENABLE_THREAT_FEEDS", False),
            "path": feed_dir,
            "path_exists": bool(feed_dir and Path(feed_dir).exists()),
        },
        "last_update": last_update,
        "sources": [
            "ClamAV",
            "YARA",
            "URLhaus",
            "ThreatFox",
            "MalwareBazaar metadata",
            "Emerging Threats",
        ],
    }


def _build_settings_view() -> dict:
    groq_configured = is_groq_api_key_configured()
    return {
        "auto_usb_mount": getattr(config, "AUTO_USB_MOUNT", False),
        "auto_assign_usb_roles": getattr(config, "AUTO_ASSIGN_USB_ROLES", False),
        "auto_prescan_when_ready": getattr(config, "AUTO_PRESCAN_WHEN_READY", False),
        "source_auto_mount": getattr(config, "SOURCE_AUTO_MOUNT", "/mnt/source"),
        "dest_auto_mount": getattr(config, "DEST_AUTO_MOUNT", "/mnt/destination"),
        "local_output_dir": config.LOCAL_OUTPUT_DIR,
        "groq_model": getattr(config, "GROQ_MODEL", "unknown"),
        "enable_ai_assessment": getattr(config, "ENABLE_AI_ASSESSMENT", False),
        "groq_api_key_configured": groq_configured,
        "groq_api_key_status": "CONFIGURED" if groq_configured else "MISSING",
        # Backward-compatible key consumed by older dashboard templates.
        "api_key_configured": groq_configured,
        "block_unknown_extensions": getattr(config, "BLOCK_UNKNOWN_EXTENSIONS", True),
        "recursive_archives": getattr(config, "RECURSIVE_ARCHIVES", True),
    }


def _build_report_bundle() -> dict:
    current = app_state.get_state()
    source = current.get("source")
    destination = current.get("destination")
    prescan = current.get("prescan_report") if isinstance(current.get("prescan_report"), dict) else None
    sanitize = current.get("sanitize_report") if isinstance(current.get("sanitize_report"), dict) else None
    ai_report = current.get("ai_report")
    risk = _calc_risk(prescan, sanitize)

    return {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "status": current.get("status"),
        "message": current.get("message"),
        "source": source,
        "destination": destination,
        "destination_fallback": None if destination else config.LOCAL_OUTPUT_DIR,
        "risk": risk,
        "prescan_report": prescan or empty_report(source.get("mountpoint") if source else None),
        "sanitize_report": sanitize or empty_sanitize_report(
            source.get("mountpoint") if source else None,
            destination.get("mountpoint") if destination else config.LOCAL_OUTPUT_DIR,
        ),
        "ai_assessment": ai_report,
        "settings": _build_settings_view(),
    }


def _render_report_html(bundle: dict) -> str:
    risk = bundle.get("risk", {})
    source = bundle.get("source") or {}
    destination = bundle.get("destination") or {}
    pre = bundle.get("prescan_report") or {}
    san = bundle.get("sanitize_report") or {}
    ai_text = bundle.get("ai_assessment") or "No AI assessment generated."

    pre_summary = pre.get("summary", {})
    san_summary = san.get("summary", {})

    def esc(v):
        return html.escape(str(v if v is not None else ""))

    def rows(items, section):
        out = []
        for item in items or []:
            out.append(
                "<tr>"
                f"<td>{esc(item.get('file') or item.get('path') or '')}</td>"
                f"<td>{esc(section)}</td>"
                f"<td>{esc(item.get('layer') or item.get('category') or item.get('action') or '')}</td>"
                f"<td>{esc(item.get('reason') or item.get('threat') or '')}</td>"
                "</tr>"
            )
        return "".join(out)

    detail_rows = ""
    detail_rows += rows(pre.get("threats"), "THREAT")
    detail_rows += rows(pre.get("suspicious"), "SUSPICIOUS")
    detail_rows += rows(pre.get("blocked"), "BLOCKED")
    detail_rows += rows(san.get("skipped"), "SKIPPED")
    detail_rows += rows(san.get("copied"), "COPIED")
    detail_rows += rows(san.get("cdr_cleaned"), "CDR_CLEANED")
    if not detail_rows:
        detail_rows = "<tr><td colspan='4'>No report details available.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>USB Sanitizer Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 20px; color: #0f172a; }}
    h1, h2 {{ margin-bottom: 8px; }}
    .meta {{ margin-bottom: 16px; color: #334155; }}
    .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 16px; }}
    .card {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 6px; text-align: left; font-size: 13px; }}
    th {{ background: #f1f5f9; }}
    pre {{ white-space: pre-wrap; border: 1px solid #cbd5e1; padding: 12px; border-radius: 8px; }}
  </style>
</head>
<body>
  <h1>USB Sanitizer Report</h1>
  <div class="meta">Generated: {esc(bundle.get("generated_at"))}</div>
  <div class="grid">
    <div class="card"><strong>Source</strong><br>{esc(source.get("mountpoint") or source.get("path") or "Not selected")}</div>
    <div class="card"><strong>Destination</strong><br>{esc(destination.get("mountpoint") or bundle.get("destination_fallback") or "Not selected")}</div>
    <div class="card"><strong>Risk Level</strong><br>{esc(risk.get("level"))} - {esc(risk.get("reason"))}</div>
    <div class="card"><strong>Copy Indicator</strong><br>{esc(risk.get("copied_indicator"))}</div>
  </div>
  <h2>Pre-scan Summary</h2>
  <div class="card">
    Total: {esc(pre_summary.get("total", 0))},
    Threats: {esc(pre_summary.get("threats", 0))},
    Suspicious: {esc(pre_summary.get("suspicious", 0))},
    Blocked: {esc(pre_summary.get("blocked", 0))},
    Clean: {esc(pre_summary.get("clean", 0))}
  </div>
  <h2>Sanitize Summary</h2>
  <div class="card">
    Total: {esc(san_summary.get("total", 0))},
    Copied: {esc(san_summary.get("copied", 0))},
    CDR Cleaned: {esc(san_summary.get("cdr_cleaned", 0))},
    Skipped Threats: {esc(san_summary.get("skipped_threats", 0))},
    Skipped Suspicious: {esc(san_summary.get("skipped_suspicious", 0))},
    Skipped Blocked: {esc(san_summary.get("skipped_blocked", 0))},
    Failed: {esc(san_summary.get("failed", 0))}
  </div>
  <h2>Details</h2>
  <table>
    <thead><tr><th>File</th><th>Status</th><th>Layer/Category</th><th>Reason/Action</th></tr></thead>
    <tbody>{detail_rows}</tbody>
  </table>
  <h2>AI Assessment</h2>
  <pre>{esc(ai_text)}</pre>
</body>
</html>"""


def empty_sanitize_report(
    source_mount: str | None = None,
    destination_mount: str | None = None,
    error: str | None = None,
):
    return {
        "source": source_mount,
        "destination": destination_mount,
        "summary": {
            "total": 0,
            "copied": 0,
            "cdr_cleaned": 0,
            "skipped_threats": 0,
            "skipped_suspicious": 0,
            "skipped_blocked": 0,
            "failed": 0,
        },
        "copied": [],
        "cdr_cleaned": [],
        "skipped": [],
        "failed": [],
        "error": error,
    }


def _is_inside(path: str | None, parent: str | None) -> bool:
    if not path or not parent:
        return False
    try:
        return os.path.commonpath([os.path.abspath(path), os.path.abspath(parent)]) == os.path.abspath(parent)
    except ValueError:
        return False


def _resolve_sanitize_destination(source_mount: str, destination: dict | None) -> tuple[str, str | None]:
    if destination and destination.get("mountpoint"):
        candidate = os.path.abspath(destination["mountpoint"])
    else:
        candidate = os.path.abspath(config.LOCAL_OUTPUT_DIR)

    # Prevent recursion (e.g., output inside source mount).
    if _is_inside(candidate, source_mount):
        fallback = os.path.abspath(os.path.join(config.LOCAL_OUTPUT_DIR, "sanitized_output"))
        candidate = fallback

    # If local output was configured inside source by mistake, force /tmp fallback.
    if _is_inside(candidate, source_mount):
        candidate = "/tmp/usb_sanitizer_output"

    os.makedirs(candidate, exist_ok=True)
    return candidate, None


def _build_prescan_sets(report: dict) -> tuple[set[str], set[str], set[str], set[str]]:
    threats = {item.get("file", "") for item in (report.get("threats") or []) if item.get("file")}
    suspicious = {item.get("file", "") for item in (report.get("suspicious") or []) if item.get("file")}
    blocked = {item.get("file", "") for item in (report.get("blocked") or []) if item.get("file")}
    clean = {item.get("file", "") for item in (report.get("clean") or []) if item.get("file")}
    return threats, suspicious, blocked, clean


def _add_sanitize_skip(report: dict, rel: str, path: str, reason: str, bucket: str):
    item = {"file": rel, "path": path, "reason": reason, "category": bucket}
    report["skipped"].append(item)
    if bucket == "threat":
        report["summary"]["skipped_threats"] += 1
    elif bucket == "suspicious":
        report["summary"]["skipped_suspicious"] += 1
    elif bucket == "blocked":
        report["summary"]["skipped_blocked"] += 1


def _add_sanitize_fail(report: dict, rel: str, path: str, reason: str):
    report["failed"].append({"file": rel, "path": path, "reason": reason})
    report["summary"]["failed"] += 1


def _has_findings(summary: dict) -> bool:
    return any(
        summary.get(key, 0) > 0
        for key in ("skipped_threats", "skipped_suspicious", "skipped_blocked", "failed")
    )



# ── Event handler (called by ScanPipeline) ──────────────────────────────────

def handle_pipeline_event(event: dict):
    """
    Called by the ScanPipeline on every progress/status/threat event.
    Updates shared state and pushes to all connected WebSocket clients.
    """
    event_type = event.get("event")

    with _state_lock:
        if event_type == "progress":
            _state["status"]       = event.get("state", "scanning")
            _state["progress"]     = event.get("percent", 0)
            _state["current_file"] = event.get("file", "")
            if _state["status"] == "prescanning":
                verb = "Pre-scanning"
            elif _state["status"] == "sanitizing":
                verb = "Sanitizing"
            else:
                verb = "Scanning"
            _state["message"]      = f"{verb} file {event['current']}/{event['total']}"

        elif event_type == "status":
            _state["status"]  = event.get("state", "idle")
            _state["message"] = event.get("message", "")
            if "summary" in event:
                _state["summary"] = event["summary"]
            if _state["status"] in ("clean", "threats_found", "prescan_done", "waiting_confirm", "ai_done"):
                _state["progress"] = 100
            if _state["status"] in (
                "prescan_done",
                "waiting_confirm",
                "sanitizing",
                "ai_generating",
                "ai_done",
                "clean",
                "threats_found",
                "usb_connected",
                "source_mounted",
                "destination_mounted",
                "ready_for_prescan",
                "demo_mode",
                "session_reset",
                "report_exported",
                "ready",
                "source_ready",
                "idle",
                "error",
            ):
                _state["current_file"] = ""

        elif event_type == "threat":
            _state["threats"].append({
                "file":   event.get("file"),
                "threat": event.get("threat"),
                "layer":  event.get("layer"),
            })

    # Push to all connected clients
    socketio.emit("update", dict(_state))


# ── Routes ───────────────────────────────────────────────────────────────────

@app.route("/")
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/state")
def api_state():
    with _state_lock:
        return jsonify(dict(_state))


@app.route("/api/log")
def api_log():
    """Return the full session log as JSON."""
    log_path = _state.get("log_path")
    if not log_path or not os.path.exists(log_path):
        return jsonify([])
    events = []
    with open(log_path, "r") as f:
        for line in f:
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return jsonify(events)


@app.route("/api/log/download")
def api_log_download():
    """Download the raw JSONL log file."""
    log_path = _state.get("log_path")
    if not log_path or not os.path.exists(log_path):
        return "No log available", 404
    return send_file(log_path, as_attachment=True)


@app.route("/api/quarantine")
def api_quarantine():
    """List quarantined file metadata (never expose content)."""
    q_dir = Path(config.QUARANTINE_DIR)
    items = []
    if q_dir.exists():
        for f in q_dir.rglob("*"):
            if f.is_file():
                items.append({
                    "name": f.name,
                    "path": str(f.relative_to(q_dir)),
                    "size": f.stat().st_size,
                })
    return jsonify(items)



@app.route("/api/usb")
def api_usb():
    return jsonify(refresh_usb_state(trigger_events=True))


@app.route("/api/usb/select", methods=["POST"])
def api_usb_select():
    data = request.get_json(force=True)

    source_id = data.get("source")
    dest_id = data.get("destination")

    source = get_device_by_id(source_id) if source_id else None
    destination = get_device_by_id(dest_id) if dest_id else None

    if not source:
        return jsonify({
            "ok": False,
            "message": "Source USB not found"
        }), 400

    if destination and destination["mountpoint"] == source["mountpoint"]:
        return jsonify({
            "ok": False,
            "message": "Source and destination cannot be the same USB"
        }), 400

    dest_mode = "manual" if destination else "manual_none"
    app_state.select_usb(
        source=source,
        destination=destination,
        source_mode="manual",
        destination_mode=dest_mode,
    )

    if destination:
        msg = f"Source: {source['label']} → Destination: {destination['label']}"
        state = "ready_for_prescan"
    else:
        msg = "Source mounted"
        state = "source_mounted"

    dispatch_status(state, msg)

    return jsonify({
        "ok": True,
        "message": "USB selection saved",
        "source": source,
        "destination": destination,
    })



@app.route("/api/prescan/start", methods=["POST"])
def api_prescan_start():
    global _auto_prescan_session_key, _auto_prescan_triggered

    current = app_state.get_state()
    source = current.get("source")
    destination = current.get("destination")

    if not source:
        return jsonify({
            "ok": False,
            "message": "Select a source USB first"
        }), 400

    if current.get("scan_running"):
        return jsonify({
            "ok": False,
            "message": "A scan is already running"
        }), 409
    if current.get("sanitize_running"):
        return jsonify({
            "ok": False,
            "message": "Sanitization is running"
        }), 409

    if source and destination:
        _auto_prescan_session_key = f"{source.get('id')}::{destination.get('id')}"
        _auto_prescan_triggered = True

    _start_prescan_worker(source, destination)

    return jsonify({
        "ok": True,
        "message": "Pre-scan started"
    })


@app.route("/api/prescan/report")
def api_prescan_report():
    current = app_state.get_state()
    report = current.get("prescan_report") or empty_report(
        current.get("source", {}).get("mountpoint") if current.get("source") else None
    )
    if current.get("last_error") and not report.get("error"):
        report["error"] = current["last_error"]
    return jsonify(report)


@app.route("/api/sanitize/start", methods=["POST"])
def api_sanitize_start():
    current = app_state.get_state()
    source = current.get("source")
    destination = current.get("destination")
    prescan_report = current.get("prescan_report")
    status = current.get("status")

    if not source:
        return jsonify({"ok": False, "message": "Select a source USB first"}), 400

    if current.get("sanitize_running"):
        return jsonify({"ok": False, "message": "Sanitization is already running"}), 409

    if current.get("scan_running"):
        return jsonify({"ok": False, "message": "Pre-scan is still running"}), 409

    if status not in {"waiting_confirm", "prescan_done"}:
        return jsonify({"ok": False, "message": "Run pre-scan first and wait for confirmation state"}), 409

    if not isinstance(prescan_report, dict) or not prescan_report.get("summary"):
        return jsonify({"ok": False, "message": "Pre-scan report not available"}), 409

    if prescan_report.get("error"):
        return jsonify({"ok": False, "message": f"Pre-scan report has error: {prescan_report['error']}"}), 409

    source_mount = os.path.abspath(source["mountpoint"])
    if not os.path.isdir(source_mount):
        return jsonify({"ok": False, "message": f"Source mount not found: {source_mount}"}), 400
    if not is_safe_source(source_mount):
        return jsonify({"ok": False, "message": f"Unsafe source path refused: {source_mount}"}), 400

    def emit(event):
        handle_pipeline_event(event)
        if _event_dispatcher:
            try:
                _event_dispatcher(event)
            except Exception as e:
                print(f"[WEB] Dispatcher failed: {e}")

    def worker():
        report = None
        try:
            dest_root, _ = _resolve_sanitize_destination(source_mount, destination)
            report = empty_sanitize_report(source_mount, dest_root)
            logger = ScanLogger()
            cdr = CDRProcessor(logger)

            app_state.update_state(
                sanitize_running=True,
                sanitize_report=report,
                ai_report=None,
                last_error=None,
                status="sanitizing",
                message="Sanitizing files..."
            )
            emit({
                "event": "status",
                "state": "sanitizing",
                "message": "Sanitizing files...",
                "summary": report["summary"],
            })

            files = list(iter_files(source_mount, destination_mount=dest_root))
            report["summary"]["total"] = len(files)

            threat_set, suspicious_set, blocked_set, clean_set = _build_prescan_sets(prescan_report)

            for index, path in enumerate(files, start=1):
                rel = os.path.relpath(path, source_mount)
                emit({
                    "event": "progress",
                    "percent": int(index * 100 / len(files)) if files else 100,
                    "current": index,
                    "total": len(files) if files else 1,
                    "file": rel,
                    "state": "sanitizing",
                })

                if rel in threat_set:
                    _add_sanitize_skip(report, rel, path, "Flagged as threat in pre-scan", "threat")
                    continue

                if rel in blocked_set:
                    _add_sanitize_skip(report, rel, path, "Blocked by policy in pre-scan", "blocked")
                    continue

                # Conservative policy for Phase 7: do not copy suspicious files.
                if rel in suspicious_set:
                    _add_sanitize_skip(report, rel, path, "Suspicious in pre-scan", "suspicious")
                    continue

                if rel not in clean_set:
                    _add_sanitize_fail(report, rel, path, "Not present in pre-scan clean list")
                    continue

                ext = os.path.splitext(rel)[1].lower()
                dest_path = os.path.join(dest_root, rel)
                os.makedirs(os.path.dirname(dest_path), exist_ok=True)

                if ext in config.CDR_EXTENSIONS:
                    cleaned_path, action = cdr.process(path, os.path.dirname(dest_path))

                    if action == "cdr_cleaned" and cleaned_path and os.path.exists(cleaned_path):
                        report["cdr_cleaned"].append({
                            "file": rel,
                            "source_path": path,
                            "destination_path": cleaned_path,
                            "action": action,
                        })
                        report["summary"]["cdr_cleaned"] += 1
                    else:
                        # Never keep original for CDR-required files when CDR did not sanitize.
                        for candidate in (cleaned_path, dest_path):
                            if candidate and os.path.exists(candidate):
                                try:
                                    os.remove(candidate)
                                except OSError:
                                    pass
                        _add_sanitize_fail(
                            report,
                            rel,
                            path,
                            f"CDR did not produce sanitized output (action={action})",
                        )
                    continue

                if ext in config.PASSTHROUGH_EXTENSIONS:
                    try:
                        shutil.copy2(path, dest_path)
                        report["copied"].append({
                            "file": rel,
                            "source_path": path,
                            "destination_path": dest_path,
                            "action": "copied",
                        })
                        report["summary"]["copied"] += 1
                    except Exception as copy_err:
                        _add_sanitize_fail(report, rel, path, f"Copy failed: {copy_err}")
                    continue

                _add_sanitize_fail(report, rel, path, f"Unsupported extension for sanitize: {ext or '[none]'}")

            final_state = "threats_found" if _has_findings(report["summary"]) else "clean"
            final_message = (
                "Sanitize complete — review sanitize report"
                if final_state == "threats_found"
                else "Sanitize complete"
            )

            app_state.update_state(
                sanitize_report=report,
                sanitize_running=False,
                last_error=None,
                status=final_state,
                message=final_message,
            )
            emit({
                "event": "status",
                "state": final_state,
                "message": final_message,
                "summary": report["summary"],
            })

        except Exception as e:
            print("[WEB] Sanitize worker failed")
            print(traceback.format_exc())
            if report is None:
                report = empty_sanitize_report(source_mount, None, error=str(e))
            else:
                report["error"] = str(e)
            app_state.update_state(
                sanitize_report=report,
                sanitize_running=False,
                last_error=str(e),
                status="error",
                message=str(e),
            )
            emit({
                "event": "status",
                "state": "error",
                "message": str(e),
            })

    threading.Thread(target=worker, daemon=True).start()
    return jsonify({"ok": True, "message": "Sanitize started"})


@app.route("/api/sanitize/report")
def api_sanitize_report():
    current = app_state.get_state()
    source_mount = current.get("source", {}).get("mountpoint") if current.get("source") else None
    destination_mount = (
        current.get("destination", {}).get("mountpoint")
        if current.get("destination")
        else config.LOCAL_OUTPUT_DIR
    )
    report = current.get("sanitize_report") or empty_sanitize_report(source_mount, destination_mount)
    if current.get("last_error") and not report.get("error"):
        report["error"] = current["last_error"]
    return jsonify(report)


@app.route("/api/ai/generate", methods=["POST"])
def api_ai_generate():
    current = app_state.get_state()
    prescan_report = current.get("prescan_report")
    sanitize_report = current.get("sanitize_report")

    if current.get("scan_running") or current.get("sanitize_running"):
        return jsonify({"ok": False, "message": "Wait for pre-scan/sanitize to complete first"}), 409

    if not isinstance(prescan_report, dict) or not prescan_report.get("summary"):
        return jsonify({"ok": False, "message": "Pre-scan report is required before AI assessment"}), 409

    if not isinstance(sanitize_report, dict) or not sanitize_report.get("summary"):
        return jsonify({"ok": False, "message": "Sanitize report is required before AI assessment"}), 409

    def emit(event):
        handle_pipeline_event(event)
        if _event_dispatcher:
            try:
                _event_dispatcher(event)
            except Exception as e:
                print(f"[WEB] Dispatcher failed: {e}")

    def worker():
        try:
            app_state.update_state(
                last_error=None,
                status="ai_generating",
                message="Generating AI assessment..."
            )
            emit({
                "event": "status",
                "state": "ai_generating",
                "message": "Generating AI assessment...",
                "summary": sanitize_report.get("summary", {}),
            })

            ai_text = generate_ai_assessment(prescan_report, sanitize_report)

            app_state.update_state(
                ai_report=ai_text,
                last_error=None,
                status="ai_done",
                message="AI assessment ready"
            )
            emit({
                "event": "status",
                "state": "ai_done",
                "message": "AI assessment ready",
                "summary": sanitize_report.get("summary", {}),
            })
        except Exception as e:
            print("[WEB] AI assessment worker failed")
            print(traceback.format_exc())
            app_state.update_state(
                ai_report=None,
                last_error=str(e),
                status="error",
                message=str(e)
            )
            emit({
                "event": "status",
                "state": "error",
                "message": str(e)
            })

    threading.Thread(target=worker, daemon=True).start()
    return jsonify({"ok": True, "message": "AI assessment started"})


@app.route("/api/ai/report")
def api_ai_report():
    current = app_state.get_state()
    ai_report = current.get("ai_report")
    if ai_report:
        return jsonify({"ok": True, "ai_report": ai_report, "error": None})
    error_msg = current.get("last_error") or "No AI report generated yet"
    return jsonify({"ok": False, "ai_report": None, "error": error_msg})


@app.route("/api/system/health")
def api_system_health():
    return jsonify(_build_system_health())


@app.route("/api/intel/status")
def api_intel_status():
    return jsonify(_build_intel_status())


@app.route("/api/settings")
def api_settings():
    return jsonify(_build_settings_view())


@app.route("/api/session/reset", methods=["POST"])
def api_session_reset():
    data = request.get_json(silent=True) or {}
    keep_usb = bool(data.get("keep_usb", True))
    clear_reports = bool(data.get("clear_reports", True))

    current = app_state.get_state()
    source = current.get("source") if keep_usb else None
    destination = current.get("destination") if keep_usb else None
    source_mode = current.get("source_selection_mode") if keep_usb else None
    destination_mode = current.get("destination_selection_mode") if keep_usb else None

    updates = {
        "scan_running": False,
        "sanitize_running": False,
        "last_error": None,
        "status": "session_reset",
        "message": "Session reset — ready for new scan",
        "source": source,
        "destination": destination,
        "source_selection_mode": source_mode,
        "destination_selection_mode": destination_mode,
    }
    if clear_reports:
        updates.update({
            "prescan_report": None,
            "sanitize_report": None,
            "ai_report": None,
        })
    app_state.update_state(**updates)

    with _state_lock:
        _state["status"] = "session_reset"
        _state["message"] = "Session reset — ready for new scan"
        _state["progress"] = 0
        _state["current_file"] = ""
        _state["summary"] = {}
        _state["threats"] = []
    socketio.emit("update", dict(_state))

    # Re-evaluate USB status after reset without losing manual selection.
    refresh_usb_state(trigger_events=False)
    dispatch_status("session_reset", "Session reset — ready for new scan")

    return jsonify({
        "ok": True,
        "message": "Session reset complete",
        "keep_usb": keep_usb,
        "clear_reports": clear_reports,
    })


@app.route("/api/report/json")
def api_report_json():
    bundle = _build_report_bundle()
    dispatch_status("report_exported", "Report exported (JSON)")
    return jsonify(bundle)


@app.route("/api/report/html")
def api_report_html():
    bundle = _build_report_bundle()
    dispatch_status("report_exported", "Report exported (HTML)")
    html_body = _render_report_html(bundle)
    return html_body, 200, {"Content-Type": "text/html; charset=utf-8"}


# ── WebSocket ────────────────────────────────────────────────────────────────

@socketio.on("connect")
def on_connect():
    """Send current state immediately on client connect."""
    with _state_lock:
        emit("update", dict(_state))


@socketio.on("request_state")
def on_request_state():
    with _state_lock:
        emit("update", dict(_state))


# ── Dashboard HTML template ──────────────────────────────────────────────────

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>USB Sanitizer</title>
<style>
  :root {
    --bg: #0f1117; --surface: #1a1d26; --border: #2a2d3a;
    --text: #e2e8f0; --muted: #64748b;
    --green: #22c55e; --red: #ef4444; --amber: #f59e0b;
    --blue: #3b82f6; --purple: #8b5cf6;
  }
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: 'Inter', system-ui, sans-serif; background: var(--bg);
         color: var(--text); min-height: 100vh; padding: 24px; }
  h1 { font-size: 1.5rem; font-weight: 600; margin-bottom: 4px; }
  .subtitle { color: var(--muted); font-size: 0.875rem; margin-bottom: 32px; }
  .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px;
          max-width: 900px; margin: 0 auto; }
  .card { background: var(--surface); border: 1px solid var(--border);
          border-radius: 12px; padding: 20px; }
  .card h2 { font-size: 0.75rem; font-weight: 600; text-transform: uppercase;
              letter-spacing: .08em; color: var(--muted); margin-bottom: 16px; }
  .status-badge { display: inline-flex; align-items: center; gap: 8px;
                  padding: 8px 16px; border-radius: 999px; font-size: 0.875rem;
                  font-weight: 600; }
  .badge-idle     { background: #1e293b; color: var(--muted); }
  .badge-scanning { background: #1e3a5f; color: var(--blue); }
  .badge-clean    { background: #14532d; color: var(--green); }
  .badge-threats_found { background: #450a0a; color: var(--red); }
  .badge-error    { background: #450a0a; color: var(--red); }
  .badge-updating { background: #2d1b6b; color: var(--purple); }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: currentColor; }
  .scanning .dot { animation: pulse 1s infinite; }
  @keyframes pulse { 0%,100%{opacity:1} 50%{opacity:.3} }
  .progress-track { background: #2a2d3a; border-radius: 999px;
                    height: 8px; margin: 12px 0 6px; overflow: hidden; }
  .progress-bar { height: 100%; border-radius: 999px;
                  background: var(--blue); transition: width .3s ease; }
  .progress-bar.clean { background: var(--green); }
  .progress-bar.threats { background: var(--red); }
  .progress-label { font-size: 0.75rem; color: var(--muted); text-align: right; }
  .current-file { font-size: 0.75rem; color: var(--muted); margin-top: 8px;
                  white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .stat-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
  .stat { text-align: center; padding: 12px; background: var(--bg);
          border-radius: 8px; }
  .stat-num { font-size: 1.75rem; font-weight: 700; }
  .stat-label { font-size: 0.7rem; color: var(--muted); margin-top: 2px; }
  .num-clean   { color: var(--green); }
  .num-threat  { color: var(--red); }
  .num-blocked { color: var(--amber); }
  .num-total   { color: var(--text); }
  .threat-list { list-style: none; max-height: 200px; overflow-y: auto; }
  .threat-item { padding: 8px 0; border-bottom: 1px solid var(--border);
                 font-size: 0.8rem; }
  .threat-item:last-child { border-bottom: none; }
  .threat-name { color: var(--red); font-weight: 600; font-size: 0.7rem;
                 margin-top: 2px; }
  .threat-layer { display: inline-block; padding: 1px 6px; border-radius: 4px;
                  font-size: 0.65rem; background: #2a2d3a; color: var(--muted); }
  .empty-state { color: var(--muted); font-size: 0.875rem; padding: 20px 0;
                 text-align: center; }
  .btn { display: inline-flex; align-items: center; gap: 6px; padding: 8px 16px;
         border-radius: 8px; font-size: 0.8rem; font-weight: 600; cursor: pointer;
         border: 1px solid var(--border); background: var(--surface);
         color: var(--text); text-decoration: none; transition: background .15s; }
  .btn:hover { background: #2a2d3a; }
  .full-width { grid-column: 1 / -1; }
  header { max-width: 900px; margin: 0 auto 28px; }
  .actions { display: flex; gap: 8px; margin-top: 16px; }
</style>
</head>
<body>
<header>
  <h1>USB Sanitizer</h1>
  <p class="subtitle" id="message">Connecting...</p>
</header>

<div class="grid">\n
  <!-- USB Selection card -->
  <div class="card full-width">
    <h2>USB Selection</h2>
    <div id="usb-list" class="empty-state">Checking USB devices...</div>

    <div class="actions">
      <button class="btn" onclick="refreshUSB()">Refresh USB</button>
      <button class="btn" onclick="saveUSBSelection()">Save Selection</button>
    </div>
  </div>

  <!-- Status card -->
  <div class="card">
    <h2>Status</h2>
    <div id="badge" class="status-badge badge-idle">
      <span class="dot"></span>
      <span id="badge-text">Idle</span>
    </div>
    <div class="progress-track">
      <div class="progress-bar" id="progress-bar" style="width:0%"></div>
    </div>
    <div class="progress-label"><span id="progress-pct">0</span>%</div>
    <div class="current-file" id="current-file">—</div>
  </div>

  <!-- Stats card -->
  <div class="card">
    <h2>Session stats</h2>
    <div class="stat-grid">
      <div class="stat">
        <div class="stat-num num-total" id="stat-total">0</div>
        <div class="stat-label">Total files</div>
      </div>
      <div class="stat">
        <div class="stat-num num-clean" id="stat-clean">0</div>
        <div class="stat-label">Clean</div>
      </div>
      <div class="stat">
        <div class="stat-num num-threat" id="stat-threats">0</div>
        <div class="stat-label">Threats</div>
      </div>
      <div class="stat">
        <div class="stat-num num-blocked" id="stat-blocked">0</div>
        <div class="stat-label">Blocked</div>
      </div>
    </div>
  </div>

  <!-- Threats card -->
  <div class="card full-width">
    <h2>Threat log</h2>
    <ul class="threat-list" id="threat-list">
      <li class="empty-state">No threats detected</li>
    </ul>
    <div class="actions">
      <a class="btn" href="/api/log/download">Download full log</a>
      <a class="btn" href="/api/quarantine" target="_blank">Quarantine list</a>
    </div>
  </div>
</div>

<script src="https://cdnjs.cloudflare.com/ajax/libs/socket.io/4.7.5/socket.io.min.js"></script>
<script>\n
let usbDevices = [];

async function refreshUSB() {
  const box = document.getElementById("usb-list");
  if (!box) return;

  try {
    const res = await fetch("/api/usb");
    const data = await res.json();
    usbDevices = data.devices || [];

    if (!usbDevices.length) {
      box.innerHTML = "No USB devices connected.";
      return;
    }

    const options = usbDevices.map(d =>
      `<option value="${d.id}">${d.label || d.name} — ${d.path} — ${d.size} — ${d.mountpoint}</option>`
    ).join("");

    const selectedSource = data.source ? data.source.id : "";
    const selectedDest = data.destination ? data.destination.id : "";

    box.innerHTML = `
      <label style="font-size:0.8rem;color:var(--muted)">Bad / Source USB</label><br>
      <select id="source-usb" style="width:100%;margin-top:6px;margin-bottom:14px;padding:8px;border-radius:8px;background:#0f1117;color:#e2e8f0;border:1px solid #2a2d3a">
        ${options}
      </select>

      <label style="font-size:0.8rem;color:var(--muted)">Clean / Destination USB</label><br>
      <select id="dest-usb" style="width:100%;margin-top:6px;margin-bottom:10px;padding:8px;border-radius:8px;background:#0f1117;color:#e2e8f0;border:1px solid #2a2d3a">
        <option value="">Use local test output folder</option>
        ${options}
      </select>

      <div style="margin-top:12px;font-size:0.8rem;color:var(--muted)">
        Select the infected/untrusted USB as source, and the clean USB as destination.
        If only one USB is connected, destination will use the local output folder.
      </div>
    `;

    if (selectedSource) document.getElementById("source-usb").value = selectedSource;
    if (selectedDest) document.getElementById("dest-usb").value = selectedDest;

  } catch (e) {
    box.innerHTML = "USB check failed: " + e;
  }
}

async function saveUSBSelection() {
  const source = document.getElementById("source-usb")?.value;
  const destination = document.getElementById("dest-usb")?.value;

  if (!source) {
    alert("Select a source USB first.");
    return;
  }

  if (source && destination && source === destination) {
    alert("Source and destination cannot be the same USB.");
    return;
  }

  const res = await fetch("/api/usb/select", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({source, destination})
  });

  const data = await res.json();
  alert(data.message || "Selection saved");
  refreshUSB();
}

setInterval(refreshUSB, 5000);
refreshUSB();
\n
const socket = io();

socket.on('connect', () => socket.emit('request_state'));

socket.on('update', data => {
  // Message
  document.getElementById('message').textContent = data.message || '';

  // Badge
  const badge = document.getElementById('badge');
  badge.className = `status-badge badge-${data.status}`;
  if (data.status === 'scanning' || data.status === 'updating') badge.classList.add('scanning');
  document.getElementById('badge-text').textContent =
    {idle:'Idle', scanning:'Scanning', clean:'All clear',
     threats_found:'Threats found', error:'Error', updating:'Updating defs',
     starting:'Starting', collecting:'Collecting files'}[data.status] || data.status;

  // Progress bar
  const bar = document.getElementById('progress-bar');
  bar.style.width = (data.progress || 0) + '%';
  bar.className = 'progress-bar' +
    (data.status === 'clean' ? ' clean' : '') +
    (data.status === 'threats_found' ? ' threats' : '');
  document.getElementById('progress-pct').textContent = data.progress || 0;
  document.getElementById('current-file').textContent = data.current_file || '—';

  // Stats
  const s = data.summary || {};
  document.getElementById('stat-total').textContent   = s.total_files || 0;
  document.getElementById('stat-clean').textContent   = s.clean_files || 0;
  document.getElementById('stat-threats').textContent = s.threatened_files || 0;
  document.getElementById('stat-blocked').textContent = s.blocked_files || 0;

  // Threat list
  const list = document.getElementById('threat-list');
  const threats = data.threats || [];
  if (threats.length === 0) {
    list.innerHTML = '<li class="empty-state">No threats detected</li>';
  } else {
    list.innerHTML = threats.map(t => `
      <li class="threat-item">
        <div>${t.file}</div>
        <div class="threat-name">${t.threat}</div>
        <span class="threat-layer">${t.layer}</span>
      </li>`).join('');
  }
});
</script>
</body>
</html>"""


def _ensure_template():
    """Write the dashboard template to disk so Flask can serve it."""
    tmpl_dir = Path(__file__).parent / "web" / "templates"
    tmpl_dir.mkdir(parents=True, exist_ok=True)
    (tmpl_dir / "dashboard.html").write_text(DASHBOARD_HTML)


def start_server(pipeline_event_fn=None):
    """
    Start the web server in a background thread.
    Optionally attach a pipeline event handler.
    Returns the handle_pipeline_event function for the pipeline to subscribe.
    """
    thread = threading.Thread(
        target=lambda: socketio.run(
            app, host=config.WEB_HOST, port=config.WEB_PORT,
            debug=False, use_reloader=False, allow_unsafe_werkzeug=True
        ),
        daemon=True
    )
    thread.start()
    return handle_pipeline_event
