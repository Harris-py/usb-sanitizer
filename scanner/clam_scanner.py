"""
ClamAV Scanner — Layer 1
Connects to clamd via Unix socket for fast scanning.
Falls back to clamscan CLI if the daemon isn't running.
"""

import os
import socket
import subprocess
from pathlib import Path

import config
from logger import ScanLogger


class ClamScanner:
    """
    Wraps ClamAV in two modes:
    - clamd socket (fast, preferred) — uses pyclamd
    - clamscan CLI (fallback)
    """

    def __init__(self, logger: ScanLogger):
        self.logger = logger
        self._cd = None
        self._use_daemon = False
        self._init_daemon()

    def _init_daemon(self):
        """Try to connect to clamd socket. Fall back to CLI if unavailable."""
        if not os.path.exists(config.CLAMAV_SOCKET):
            self.logger.warning("ClamAV: clamd socket not found, using clamscan CLI")
            return

        if self._ping_daemon_socket():
            self._use_daemon = True
            self.logger.info("ClamAV: clamd socket reachable")
        else:
            self.logger.warning("ClamAV: clamd socket unreachable, using clamscan CLI")
            return

        # Optional pyclamd client for directory multi-scan path.
        try:
            import pyclamd
            self._cd = pyclamd.ClamdUnixSocket(config.CLAMAV_SOCKET)
            self._cd.ping()
            self.logger.info("ClamAV: pyclamd client ready for daemon directory scans")
        except Exception as e:
            self.logger.warning(f"ClamAV: pyclamd unavailable for directory scans ({e})")

    def update_definitions(self) -> bool:
        """Run freshclam to pull latest virus definitions before scanning."""
        self.logger.info("ClamAV: updating virus definitions...")
        try:
            result = subprocess.run(
                ["freshclam", "--quiet"],
                capture_output=True, text=True, timeout=120
            )
            if result.returncode == 0:
                self.logger.info("ClamAV: definitions up to date")
                return True
            else:
                self.logger.warning(f"ClamAV: freshclam returned {result.returncode}")
                return False
        except subprocess.TimeoutExpired:
            self.logger.warning("ClamAV: freshclam timed out — continuing with existing defs")
            return False
        except FileNotFoundError:
            self.logger.error("ClamAV: freshclam not found — is clamav installed?")
            return False

    def scan_file(self, filepath: str) -> tuple[bool, str]:
        """
        Scan a single file.

        Returns:
            (is_clean: bool, threat_name: str)
            threat_name is empty string if clean.
        """
        path = Path(filepath)
        if not path.is_file():
            return True, ""

        # Check file size limit
        size_mb = path.stat().st_size / (1024 * 1024)
        if size_mb > config.MAX_FILE_SIZE_MB:
            self.logger.warning(f"ClamAV: skipping {filepath} — {size_mb:.1f}MB exceeds limit")
            return True, ""

        if self._use_daemon:
            is_clean, threat = self._scan_daemon_stream(filepath)
            if is_clean is not None:
                return is_clean, threat

            self.logger.warning(
                f"ClamAV: clamd stream scan failed for {filepath}; trying clamdscan --fdpass"
            )
            is_clean, threat = self._scan_clamdscan_fdpass(filepath)
            if is_clean is not None:
                return is_clean, threat

            self.logger.warning(
                f"ClamAV: clamdscan --fdpass failed for {filepath}; falling back to clamscan"
            )

        return self._scan_cli(filepath)

    def scan_directory(self, dirpath: str) -> list[dict]:
        """
        Scan an entire directory recursively.
        Returns a list of threat dicts: {filepath, threat_name}
        """
        threats = []
        self.logger.info(f"ClamAV: scanning directory {dirpath}")

        if self._use_daemon and self._cd is not None:
            try:
                results = self._cd.multiscan_file(dirpath)
                if results:
                    for filepath, (status, threat) in results.items():
                        if status == "FOUND":
                            threats.append({"filepath": filepath, "threat_name": threat})
            except Exception as e:
                self.logger.error(f"ClamAV daemon scan error: {e}")
                # Fall back to CLI for directory scan
                threats = self._scan_dir_cli(dirpath)
        else:
            if self._use_daemon and self._cd is None:
                self.logger.warning(
                    "ClamAV: daemon reachable but pyclamd directory scan unavailable; using clamscan"
                )
            threats = self._scan_dir_cli(dirpath)

        if threats:
            self.logger.warning(f"ClamAV: found {len(threats)} threats in {dirpath}")
        else:
            self.logger.info(f"ClamAV: directory clean — {dirpath}")

        return threats

    # ── Internal ────────────────────────────────────────────────────────────

    def _ping_daemon_socket(self) -> bool:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(min(config.CLAMAV_TIMEOUT, 5))
                sock.connect(config.CLAMAV_SOCKET)
                sock.sendall(b"nPING\n")
                response = sock.recv(128).decode("utf-8", errors="replace").strip()
                return "PONG" in response
        except Exception as e:
            self.logger.warning(f"ClamAV: clamd ping failed ({e})")
            return False

    def _scan_daemon_stream(self, filepath: str) -> tuple[bool | None, str]:
        """Scan by streaming file contents to clamd over INSTREAM."""
        try:
            self.logger.info(f"ClamAV: scanning via clamd INSTREAM socket — {filepath}")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(config.CLAMAV_TIMEOUT)
                sock.connect(config.CLAMAV_SOCKET)
                sock.sendall(b"nINSTREAM\n")
                with open(filepath, "rb") as f:
                    while True:
                        chunk = f.read(64 * 1024)
                        if not chunk:
                            break
                        sock.sendall(len(chunk).to_bytes(4, "big"))
                        sock.sendall(chunk)
                sock.sendall((0).to_bytes(4, "big"))
                response = sock.recv(4096).decode("utf-8", errors="replace").strip()

            # Typical responses:
            # "stream: OK"
            # "stream: Eicar-Test-Signature FOUND"
            if "FOUND" in response:
                threat = response.split(":", 1)[-1].replace("FOUND", "").strip()
                return False, threat
            if "OK" in response:
                return True, ""

            self.logger.warning(f"ClamAV: unexpected clamd INSTREAM response: {response}")
            return None, ""
        except Exception as e:
            self.logger.error(f"ClamAV daemon INSTREAM error on {filepath}: {e}")
            return None, ""

    def _scan_clamdscan_fdpass(self, filepath: str) -> tuple[bool | None, str]:
        """Scan with clamdscan using --fdpass so clamd can read caller-opened files."""
        try:
            self.logger.info(f"ClamAV: scanning via clamdscan --fdpass — {filepath}")
            result = subprocess.run(
                ["clamdscan", "--fdpass", "--no-summary", "--infected", filepath],
                capture_output=True,
                text=True,
                timeout=config.CLAMAV_TIMEOUT,
            )

            if result.returncode == 0:
                return True, ""
            if result.returncode == 1:
                for line in result.stdout.splitlines():
                    if "FOUND" in line:
                        threat = line.split(":", 1)[-1].replace("FOUND", "").strip()
                        return False, threat
                return False, "Unknown threat"

            stderr = result.stderr.strip() or "unknown error"
            self.logger.warning(
                f"ClamAV: clamdscan --fdpass returned {result.returncode} for {filepath}: {stderr}"
            )
            return None, ""
        except subprocess.TimeoutExpired:
            self.logger.error(f"ClamAV: clamdscan --fdpass timed out for {filepath}")
            return None, ""
        except FileNotFoundError:
            self.logger.error("ClamAV: clamdscan not found — cannot use --fdpass fallback")
            return None, ""

    def _scan_cli(self, filepath: str) -> tuple[bool, str]:
        try:
            self.logger.info(f"ClamAV: scanning via clamscan CLI fallback — {filepath}")
            result = subprocess.run(
                ["clamscan", "--no-summary", "--infected", filepath],
                capture_output=True, text=True,
                timeout=config.CLAMAV_TIMEOUT
            )
            if result.returncode == 1:  # Virus found
                # Parse: "/path/to/file: ThreatName FOUND"
                for line in result.stdout.splitlines():
                    if "FOUND" in line:
                        threat = line.split(":")[-1].replace("FOUND", "").strip()
                        return False, threat
            return True, ""
        except subprocess.TimeoutExpired:
            self.logger.error(f"ClamAV: scan timed out for {filepath}")
            return True, ""
        except FileNotFoundError:
            self.logger.error("ClamAV: clamscan not found — install clamav")
            return True, ""

    def _scan_dir_cli(self, dirpath: str) -> list[dict]:
        threats = []
        try:
            result = subprocess.run(
                ["clamscan", "-r", "--no-summary", "--infected", dirpath],
                capture_output=True, text=True, timeout=300
            )
            for line in result.stdout.splitlines():
                if "FOUND" in line:
                    parts = line.rsplit(":", 1)
                    if len(parts) == 2:
                        fp = parts[0].strip()
                        threat = parts[1].replace("FOUND", "").strip()
                        threats.append({"filepath": fp, "threat_name": threat})
        except Exception as e:
            self.logger.error(f"ClamAV CLI dir scan error: {e}")
        return threats
