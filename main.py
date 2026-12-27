"""
USB Sanitizer — Main Pipeline Orchestrator (v2)

Layers:
  1a. ClamAV          — known Windows + Linux signatures
  1b. Linux Scanner   — ELF analysis, script analysis, rootkit strings
  2.  YARA            — behavioural pattern matching
  3.  CDR             — Content Disarm & Reconstruct (PyCIRCLean-based)
"""

import os
import shutil
from pathlib import Path
from typing import Callable

import config
from logger import ScanLogger
from scanner.clam_scanner import ClamScanner
from scanner.yara_scanner import YaraScanner
from scanner.linux_scanner import LinuxMalwareScanner
from scanner.cdr_processor import CDRProcessor


class ScanPipeline:

    def __init__(self):
        self.logger = ScanLogger()
        self.clam   = ClamScanner(self.logger)
        self.yara   = YaraScanner(self.logger)
        self.linux  = LinuxMalwareScanner(self.logger)
        self.cdr    = CDRProcessor(self.logger)
        self._cancelled    = False
        self._subscribers: list[Callable[[dict], None]] = []

    def subscribe(self, callback: Callable[[dict], None]):
        self._subscribers.append(callback)

    def cancel(self):
        self._cancelled = True
        self.logger.warning("Pipeline: cancellation requested")

    def run(self) -> dict:
        self._cancelled = False
        self._emit("status", {"state": "starting", "message": "Initialising..."})

        if not self._check_usb_mounts():
            self._emit("status", {"state": "error", "message": "USB not mounted"})
            return self.logger.get_summary()

        if config.AUTO_UPDATE_DEFS:
            self._emit("status", {"state": "updating",
                                   "message": "Updating virus definitions..."})
            self.clam.update_definitions()

        self._emit("status", {"state": "collecting", "message": "Collecting files..."})
        files = self._collect_files(config.SOURCE_MOUNT)
        total = len(files)
        self.logger.info(f"Pipeline: {total} files to process")
        self._emit("status", {"state": "scanning",
                               "message": f"Scanning {total} files...", "total": total})

        for idx, src_path in enumerate(files):
            if self._cancelled:
                self.logger.warning("Pipeline: cancelled")
                break

            rel_path = os.path.relpath(src_path, config.SOURCE_MOUNT)
            percent  = int(((idx + 1) / total) * 100) if total else 100

            self._emit("progress", {
                "current": idx + 1, "total": total,
                "percent": percent, "file": rel_path, "state": "scanning",
            })
            self._process_file(src_path, rel_path)

        summary = self.logger.finish()
        state   = "threats_found" if summary["threatened_files"] > 0 else "clean"
        self._emit("status", {
            "state": state,
            "message": "Cancelled" if self._cancelled else "Complete",
            "summary": summary,
        })
        return summary

    def _process_file(self, src_path: str, rel_path: str):
        # Layer 1a: ClamAV
        is_clean, threat_name = self.clam.scan_file(src_path)
        if not is_clean:
            self._quarantine(src_path, rel_path, threat_name, "clamav")
            self._emit("threat", {"file": rel_path, "threat": threat_name, "layer": "ClamAV"})
            return

        # Layer 1b: Linux malware scanner
        lx_clean, lx_category, lx_indicators = self.linux.scan_file(src_path)
        if not lx_clean:
            threat_desc = f"{lx_category} — {'; '.join(lx_indicators[:3])}"
            self._quarantine(src_path, rel_path, threat_desc, "linux_scanner")
            self._emit("threat", {
                "file": rel_path, "threat": threat_desc,
                "layer": "Linux Scanner", "indicators": lx_indicators,
            })
            return
        if lx_indicators:
            self.logger.file_event(src_path, "passthrough",
                detail=f"Linux warnings: {'; '.join(lx_indicators)}", layer="linux_scanner")

        # Layer 2: YARA
        yara_clean, yara_matches = self.yara.scan_file(src_path)
        if not yara_clean:
            threat_summary = ", ".join(m["rule"] for m in yara_matches)
            self._quarantine(src_path, rel_path, threat_summary, "yara")
            self._emit("threat", {
                "file": rel_path, "threat": threat_summary,
                "layer": "YARA", "matches": yara_matches,
            })
            return
        if yara_matches:
            self.logger.file_event(src_path, "passthrough",
                detail=f"YARA low-severity: {', '.join(m['rule'] for m in yara_matches)}",
                layer="yara")

        # Layer 3: CDR
        dest_dir  = self._mirror_dest_dir(rel_path)
        dest_path, action = self.cdr.process(src_path, dest_dir)
        if dest_path:
            self.logger.file_event(src_path, action, layer="cdr")

    def _check_usb_mounts(self) -> bool:
     if not os.path.ismount(config.SOURCE_MOUNT):
        self.logger.error(f"Not mounted: {config.SOURCE_MOUNT}")
        return False
     if not os.path.exists(config.DEST_MOUNT):
        os.makedirs(config.DEST_MOUNT, exist_ok=True)
        self.logger.info(f"Created destination: {config.DEST_MOUNT}")
     return True

    def _collect_files(self, directory: str) -> list[str]:
        files = []
        for root, _, filenames in os.walk(directory):
            for fname in filenames:
                fpath = os.path.join(root, fname)
                try:
                    files.append((os.path.getsize(fpath), fpath))
                except OSError:
                    pass
        files.sort(key=lambda x: x[0])
        return [f for _, f in files]

    def _mirror_dest_dir(self, rel_path: str) -> str:
        dest_dir = os.path.join(config.DEST_MOUNT, os.path.dirname(rel_path))
        os.makedirs(dest_dir, exist_ok=True)
        return dest_dir

    def _quarantine(self, src_path: str, rel_path: str, threat: str, layer: str):
        q_dest = os.path.join(config.QUARANTINE_DIR, rel_path)
        os.makedirs(os.path.dirname(q_dest), exist_ok=True)
        try:
            shutil.copy2(src_path, q_dest)
        except Exception as e:
            self.logger.error(f"Quarantine copy failed: {e}")
        self.logger.file_event(src_path, "quarantined",
            threat_name=threat, detail=f"-> {q_dest}", layer=layer)

    def _emit(self, event_type: str, data: dict):
        event = {"event": event_type, **data}
        for cb in self._subscribers:
            try:
                cb(event)
            except Exception:
                pass
