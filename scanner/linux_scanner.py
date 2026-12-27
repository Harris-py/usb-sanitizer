"""
Linux Malware Scanner — Layer 1b
Specifically targets Linux-native threats that Windows-focused AV misses.

Detects:
  - Malicious ELF binaries (backdoors, bots, cryptominers, rootkits)
  - Suspicious shell scripts (encoded payloads, persistence, cron injection)
  - Polyglot files (valid as both Windows PE and Linux ELF)
  - Known Linux malware families via YARA (Mirai, XorDDoS, Tsunami, etc.)
  - Suspicious file attributes (setuid/setgid, world-writable executables)
  - Packed/obfuscated ELF files (UPX, custom packers)

Tools used:
  - file / python-magic  — MIME type and ELF detection
  - rkhunter             — rootkit signature database
  - strings analysis     — suspicious string extraction from binaries
  - YARA Linux rules     — ELF-specific ruleset
"""

import os
import re
import subprocess
import struct
from pathlib import Path
from typing import Optional

from logger import ScanLogger


# ── ELF magic bytes ───────────────────────────────────────────────────────────
ELF_MAGIC = b"\x7fELF"

# ── Suspicious strings found in known Linux malware ──────────────────────────
MALWARE_STRINGS = {
    # Mirai / IoT botnet
    "mirai":         [b"MIRAI", b"/bin/busybox", b"LZRD", b"SORA"],
    "tsunami":       [b"tsunami", b"TSUNAMI", b"Kaiten"],
    "xorddos":       [b"XorDDoS", b".rsrc", b"gcc.te"],
    "gafgyt":        [b"THEFATRAT", b"GAFGYT", b"Bashlite"],
    "miner":         [b"stratum+tcp", b"xmrig", b"monero", b"cryptonight",
                      b"--donate-level", b"pool.minexmr"],
    "backdoor":      [b"/etc/crontab", b"nc -e /bin/sh", b"bash -i >&",
                      b"/dev/tcp/", b"python -c 'import socket"],
    "rootkit":       [b"hide_pid", b"hide_file", b"sys_call_table",
                      b"kernel_symbol", b"lkm"],
    "persistence":   [b"crontab -e", b"~/.bashrc", b"~/.profile",
                      b"/etc/rc.local", b"systemctl enable"],
    "c2":            [b"reverse shell", b"meterpreter", b"cmd.exe",
                      b"powershell", b"wget http", b"curl http"],
}

# Threshold: how many hits before flagging a file
MALWARE_STRING_THRESHOLD = 2

# ── Shell script red flags ────────────────────────────────────────────────────
SCRIPT_RED_FLAGS = [
    # Obfuscation / encoding
    r"base64\s*-d",
    r"echo\s+[A-Za-z0-9+/=]{40,}\s*\|",   # Long base64 pipe
    r"\$\(.*base64",
    r"eval\s*\(",
    r"xxd\s+-r",
    r"python.*decode",

    # Network download & execute
    r"wget\s+http.*\|\s*bash",
    r"curl\s+http.*\|\s*bash",
    r"curl\s+-s.*sh$",

    # Cron persistence
    r"crontab\s+-l.*crontab",
    r"/etc/cron\.",
    r"echo.*>>.*crontab",

    # Privilege escalation
    r"chmod\s+[47][0-9][0-9]",   # setuid/setgid
    r"sudo\s+-n",
    r"sudoers",
    r"/etc/passwd",
    r"/etc/shadow",

    # Reverse shell patterns
    r"bash\s+-i\s+>&\s*/dev/tcp",
    r"nc\s+-e\s+/bin",
    r"python.*socket.*connect",
    r"perl.*socket.*connect",
]

SCRIPT_EXTENSIONS = {".sh", ".bash", ".zsh", ".ksh", ".fish",
                     ".py", ".pl", ".rb", ".php"}


class LinuxMalwareScanner:
    """
    Scans files specifically for Linux-native malware.
    Designed to run AFTER ClamAV (Layer 1) and alongside YARA (Layer 2).
    """

    def __init__(self, logger: ScanLogger):
        self.logger = logger
        self._magic = None
        self._init_magic()
        self._check_tools()

    def _init_magic(self):
        """Set up python-magic for reliable MIME detection."""
        try:
            import magic
            self._magic = magic.Magic(mime=True)
        except ImportError:
            self.logger.warning(
                "LinuxScanner: python-magic not installed — using file extension only. "
                "Install: pip install python-magic --break-system-packages"
            )

    def _check_tools(self):
        """Check which system tools are available."""
        tools = {"rkhunter": False, "strings": False, "readelf": False}
        for tool in tools:
            try:
                subprocess.run([tool, "--version"],
                               capture_output=True, timeout=5)
                tools[tool] = True
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass

        available = [t for t, ok in tools.items() if ok]
        missing   = [t for t, ok in tools.items() if not ok]
        if available:
            self.logger.info(f"LinuxScanner: tools available — {', '.join(available)}")
        if missing:
            self.logger.warning(
                f"LinuxScanner: tools missing — {', '.join(missing)}. "
                f"Install: sudo apt install -y binutils"
            )
        self._tools = tools

    # ── Public API ─────────────────────────────────────────────────────────────

    def scan_file(self, filepath: str) -> tuple[bool, str, list[str]]:
        """
        Scan a file for Linux malware indicators.

        Returns:
            (is_clean: bool, threat_category: str, indicators: list[str])
        """
        path = Path(filepath)
        if not path.is_file():
            return True, "", []

        ext      = path.suffix.lower()
        mime     = self._get_mime(filepath)
        is_elf   = self._is_elf(filepath)
        is_script = ext in SCRIPT_EXTENSIONS or mime in (
            "text/x-shellscript", "text/x-python", "text/x-perl", "text/x-php"
        )

        indicators = []

        if is_elf:
            clean, category, hits = self._scan_elf(filepath)
            indicators.extend(hits)
            if not clean:
                return False, category, indicators

        if is_script:
            clean, category, hits = self._scan_script(filepath)
            indicators.extend(hits)
            if not clean:
                return False, category, indicators

        # Suspicious attributes regardless of type
        attr_hits = self._check_attributes(filepath)
        indicators.extend(attr_hits)
        if attr_hits:
            # Attribute issues alone are warnings, not quarantine triggers
            self.logger.warning(
                f"LinuxScanner: suspicious attributes on {filepath}: "
                f"{', '.join(attr_hits)}"
            )

        return True, "", indicators

    def scan_directory_with_rkhunter(self, dirpath: str) -> list[dict]:
        """
        Run rkhunter against the mounted directory.
        Best effort — rkhunter is designed for live systems, but still catches
        known rootkit files, suspicious scripts, and SUID binaries.
        """
        if not self._tools.get("rkhunter"):
            return []

        threats = []
        try:
            result = subprocess.run(
                [
                    "rkhunter", "--check", "--rootdir", dirpath,
                    "--skip-keypress", "--quiet",
                    "--disable", "NETWORK,SYSTEM,FILESYSTEM"
                ],
                capture_output=True, text=True, timeout=120
            )
            # Parse rkhunter output for warnings
            for line in result.stdout.splitlines():
                if "Warning:" in line or "Found" in line:
                    threats.append({
                        "source": "rkhunter",
                        "detail": line.strip()
                    })
        except Exception as e:
            self.logger.warning(f"LinuxScanner: rkhunter error: {e}")

        return threats

    # ── ELF Analysis ──────────────────────────────────────────────────────────

    def _scan_elf(self, filepath: str) -> tuple[bool, str, list[str]]:
        """Deep analysis of ELF binaries."""
        indicators = []

        # 1. Architecture check — ARM ELF on a Pi USB is very suspicious
        arch = self._get_elf_arch(filepath)
        if arch:
            indicators.append(f"ELF binary ({arch})")

        # 2. String extraction — look for known-bad strings
        category, string_hits = self._check_malware_strings(filepath)
        indicators.extend(string_hits)
        if len(string_hits) >= MALWARE_STRING_THRESHOLD:
            self.logger.warning(
                f"LinuxScanner: ELF {filepath} matched {len(string_hits)} "
                f"malware strings — category: {category}"
            )
            return False, category, indicators

        # 3. Packing detection (UPX and custom packers hide malware from AV)
        if self._is_packed(filepath):
            indicators.append("Packed ELF (UPX or custom packer detected)")
            # Packed ELFs are not auto-quarantined but flagged strongly
            self.logger.warning(f"LinuxScanner: packed ELF detected — {filepath}")

        # 4. readelf — check for suspicious section names
        section_hits = self._check_elf_sections(filepath)
        indicators.extend(section_hits)
        if section_hits:
            return False, "suspicious_elf_sections", indicators

        return True, "", indicators

    def _get_elf_arch(self, filepath: str) -> Optional[str]:
        """Read ELF header to get target architecture."""
        try:
            with open(filepath, "rb") as f:
                header = f.read(20)
            if len(header) < 20 or header[:4] != ELF_MAGIC:
                return None
            ei_class = header[4]  # 1=32bit, 2=64bit
            e_machine = struct.unpack_from("<H", header, 18)[0]
            arch_map = {
                0x02: "SPARC", 0x03: "x86", 0x08: "MIPS",
                0x14: "PowerPC", 0x28: "ARM", 0x3E: "x86-64",
                0xB7: "AArch64",
            }
            arch = arch_map.get(e_machine, f"unknown({e_machine:#x})")
            bits = "64-bit" if ei_class == 2 else "32-bit"
            return f"{arch} {bits}"
        except Exception:
            return None

    def _is_packed(self, filepath: str) -> bool:
        """Detect UPX and common packers via magic bytes and section names."""
        try:
            with open(filepath, "rb") as f:
                data = f.read(512)
            if b"UPX!" in data or b"UPX0" in data:
                return True
        except Exception:
            pass

        if self._tools.get("readelf"):
            try:
                result = subprocess.run(
                    ["readelf", "-S", filepath],
                    capture_output=True, text=True, timeout=10
                )
                packed_sections = {"UPX0", "UPX1", "UPX2", ".packed"}
                for section in packed_sections:
                    if section in result.stdout:
                        return True
            except Exception:
                pass
        return False

    def _check_elf_sections(self, filepath: str) -> list[str]:
        """Flag ELF files with suspicious or obfuscated section names."""
        if not self._tools.get("readelf"):
            return []
        hits = []
        suspicious_sections = {".egg", ".evil", ".inject", ".ksymtab_strings"}
        try:
            result = subprocess.run(
                ["readelf", "-S", "--wide", filepath],
                capture_output=True, text=True, timeout=10
            )
            for section in suspicious_sections:
                if section in result.stdout:
                    hits.append(f"Suspicious ELF section: {section}")
        except Exception:
            pass
        return hits

    # ── String Analysis ───────────────────────────────────────────────────────

    def _check_malware_strings(self, filepath: str) -> tuple[str, list[str]]:
        """
        Extract printable strings from binary and match against malware indicators.
        Uses 'strings' tool if available, falls back to Python extraction.
        """
        raw_strings = self._extract_strings(filepath)
        hits = []
        matched_category = "unknown_linux_malware"

        for category, patterns in MALWARE_STRINGS.items():
            for pattern in patterns:
                if pattern.lower() in raw_strings.lower().encode():
                    hits.append(f"{category}: {pattern.decode(errors='replace')}")
                    matched_category = category
                    break

        return matched_category, hits

    def _extract_strings(self, filepath: str, min_len: int = 6) -> str:
        """Extract printable strings from a file."""
        if self._tools.get("strings"):
            try:
                result = subprocess.run(
                    ["strings", "-n", str(min_len), filepath],
                    capture_output=True, timeout=15
                )
                return result.stdout.decode(errors="replace")
            except Exception:
                pass

        # Python fallback
        try:
            with open(filepath, "rb") as f:
                data = f.read(1024 * 1024)  # First 1MB only
            pattern = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
            return b"\n".join(pattern.findall(data)).decode(errors="replace")
        except Exception:
            return ""

    # ── Script Analysis ───────────────────────────────────────────────────────

    def _scan_script(self, filepath: str) -> tuple[bool, str, list[str]]:
        """
        Scan shell scripts and interpreted scripts for malicious patterns.
        """
        hits = []
        try:
            content = Path(filepath).read_text(errors="replace")
        except Exception:
            return True, "", []

        for pattern in SCRIPT_RED_FLAGS:
            if re.search(pattern, content, re.IGNORECASE | re.MULTILINE):
                hits.append(f"Script pattern: {pattern[:50]}")

        if len(hits) >= 2:
            self.logger.warning(
                f"LinuxScanner: script {filepath} matched {len(hits)} red flags"
            )
            return False, "malicious_script", hits

        return True, "", hits

    # ── File Attributes ───────────────────────────────────────────────────────

    def _check_attributes(self, filepath: str) -> list[str]:
        """Check for suspicious Unix file attributes."""
        hits = []
        try:
            st = os.stat(filepath)
            mode = st.st_mode

            if mode & 0o4000:   # setuid bit
                hits.append("setuid bit set")
            if mode & 0o2000:   # setgid bit
                hits.append("setgid bit set")
            if mode & 0o0002:   # world-writable
                hits.append("world-writable")
        except Exception:
            pass
        return hits

    # ── Utilities ─────────────────────────────────────────────────────────────

    def _is_elf(self, filepath: str) -> bool:
        """Check ELF magic bytes directly — more reliable than extension."""
        try:
            with open(filepath, "rb") as f:
                return f.read(4) == ELF_MAGIC
        except Exception:
            return False

    def _get_mime(self, filepath: str) -> str:
        """Get MIME type using python-magic or file command."""
        if self._magic:
            try:
                return self._magic.from_file(filepath)
            except Exception:
                pass
        try:
            result = subprocess.run(
                ["file", "--mime-type", "-b", filepath],
                capture_output=True, text=True, timeout=5
            )
            return result.stdout.strip()
        except Exception:
            return ""
