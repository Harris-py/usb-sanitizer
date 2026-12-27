"""
Structured audit logger — every file action written as JSON.
One log file per session, named by timestamp.
"""

import json
import logging
import os
from datetime import datetime
from pathlib import Path

import config


class ScanLogger:
    """
    Writes a structured JSON-lines audit log (one JSON object per line).
    Also emits human-readable logs to stdout via Python's logging module.
    """

    def __init__(self):
        Path(config.LOG_DIR).mkdir(parents=True, exist_ok=True)
        self.session_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.log_path = os.path.join(config.LOG_DIR, f"session_{self.session_id}.jsonl")
        self.summary = {
            "session_id":        self.session_id,
            "started_at":        datetime.now().isoformat(),
            "finished_at":       None,
            "total_files":       0,
            "clean_files":       0,
            "threatened_files":  0,
            "quarantined_files": 0,
            "blocked_files":     0,
            "skipped_files":     0,
            "errors":            0,
        }

        # Stdout logger
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s [%(levelname)s] %(message)s",
            datefmt="%H:%M:%S",
        )
        self._log = logging.getLogger("USBSanitizer")
        self._log.info(f"Session {self.session_id} started. Log: {self.log_path}")

    # ── Public methods ──────────────────────────────────────────────────────

    def file_event(self, filepath: str, action: str, detail: str = "",
                   threat_name: str = "", layer: str = ""):
        """Log a single file processing event."""
        event = {
            "ts":          datetime.now().isoformat(),
            "type":        "file",
            "filepath":    filepath,
            "action":      action,       # clean | quarantined | blocked | skipped | error | cdr_cleaned
            "layer":       layer,        # clamav | yara | cdr | policy
            "threat_name": threat_name,
            "detail":      detail,
        }
        self._write(event)
        self._update_summary(action)

        level = logging.WARNING if action in ("quarantined", "blocked") else logging.INFO
        self._log.log(level, f"[{action.upper():12}] [{layer:8}] {filepath}  {threat_name or detail}")

    def info(self, message: str):
        self._write({"ts": datetime.now().isoformat(), "type": "info", "message": message})
        self._log.info(message)

    def warning(self, message: str):
        self._write({"ts": datetime.now().isoformat(), "type": "warning", "message": message})
        self._log.warning(message)

    def error(self, message: str):
        self._write({"ts": datetime.now().isoformat(), "type": "error", "message": message})
        self._log.error(message)
        self.summary["errors"] += 1

    def finish(self):
        self.summary["finished_at"] = datetime.now().isoformat()
        self._write({"type": "summary", **self.summary})
        self._log.info(
            f"Session complete — "
            f"clean={self.summary['clean_files']}  "
            f"threats={self.summary['threatened_files']}  "
            f"blocked={self.summary['blocked_files']}  "
            f"errors={self.summary['errors']}"
        )
        return self.summary

    def get_summary(self) -> dict:
        return dict(self.summary)

    def get_log_path(self) -> str:
        return self.log_path

    # ── Internal ────────────────────────────────────────────────────────────

    def _write(self, obj: dict):
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(obj) + "\n")

    def _update_summary(self, action: str):
        self.summary["total_files"] += 1
        mapping = {
            "clean":       "clean_files",
            "cdr_cleaned": "clean_files",
            "quarantined": "threatened_files",
            "blocked":     "blocked_files",
            "skipped":     "skipped_files",
            "error":       "errors",
        }
        key = mapping.get(action)
        if key:
            self.summary[key] += 1
        if action == "quarantined":
            self.summary["quarantined_files"] += 1
