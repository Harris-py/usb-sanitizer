"""
YARA Scanner — Layer 2
Runs YARA rules against files that passed ClamAV.
Catches unknown/new malware by behaviour patterns rather than signatures.

Community rules: github.com/Yara-Rules/rules
                 github.com/Neo23x0/signature-base
"""

import os
from pathlib import Path

import config
from logger import ScanLogger

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False


# Severity tags embedded in YARA rule metadata
HIGH_SEVERITY_TAGS = {"critical", "high", "malware", "ransomware", "trojan",
                      "worm", "rootkit", "backdoor", "exploit", "rat"}


class YaraScanner:
    """
    Compiles all .yar / .yara files from configured directories
    into a single ruleset for fast scanning.
    """

    def __init__(self, logger: ScanLogger):
        self.logger = logger
        self.rules = None
        self._rule_count = 0

        if not YARA_AVAILABLE:
            self.logger.warning(
                "YARA: yara-python not installed — layer 2 disabled. "
                "Install with: pip install yara-python --break-system-packages"
            )
            return

        self._compile_rules()

    def _compile_rules(self):
        """Collect and compile all YARA rules from configured directories."""
        sources = {}  # namespace → filepath

        for rules_dir in config.YARA_RULES_DIRS:
            p = Path(rules_dir)
            if not p.exists():
                self.logger.warning(f"YARA: rules directory not found — {rules_dir}")
                continue

            for rule_file in p.rglob("*.yar"):
                ns = str(rule_file.relative_to(p)).replace(os.sep, "_").replace(".yar", "")
                sources[ns] = str(rule_file)
            for rule_file in p.rglob("*.yara"):
                ns = str(rule_file.relative_to(p)).replace(os.sep, "_").replace(".yara", "")
                sources[ns] = str(rule_file)

        if not sources:
            self.logger.warning("YARA: no rule files found — layer 2 will pass all files")
            return

        # Compile rules one by one, skipping broken files
        good_sources = {}
        for ns, path in sources.items():
            try:
                yara.compile(filepath=path)   # Test compile
                good_sources[ns] = path
            except yara.SyntaxError as e:
                self.logger.warning(f"YARA: skipping broken rule {path}: {e}")

        if not good_sources:
            self.logger.warning("YARA: all rule files failed to compile")
            return

        try:
            self.rules = yara.compile(filepaths=good_sources)
            self._rule_count = len(good_sources)
            self.logger.info(f"YARA: compiled {self._rule_count} rule files")
        except Exception as e:
            self.logger.error(f"YARA: compilation failed: {e}")

    def scan_file(self, filepath: str) -> tuple[bool, list[dict]]:
        """
        Scan a single file against all compiled YARA rules.

        Returns:
            (is_clean: bool, matches: list of match dicts)
            Each match dict: {rule, tags, meta, severity}
        """
        if not YARA_AVAILABLE or self.rules is None:
            return True, []

        path = Path(filepath)
        if not path.is_file():
            return True, []

        try:
            matches = self.rules.match(filepath, timeout=30)
        except yara.TimeoutError:
            self.logger.warning(f"YARA: timeout scanning {filepath}")
            return True, []
        except Exception as e:
            self.logger.error(f"YARA: error scanning {filepath}: {e}")
            return True, []

        if not matches:
            return True, []

        match_details = []
        is_high_severity = False

        for match in matches:
            severity = self._get_severity(match)
            if severity in HIGH_SEVERITY_TAGS:
                is_high_severity = True

            match_details.append({
                "rule":     match.rule,
                "tags":     list(match.tags),
                "meta":     dict(match.meta),
                "severity": severity,
                "strings":  [str(s) for s in match.strings[:5]],  # First 5 matching strings
            })

        # Only flag as dirty if high-severity match found
        # Low-severity matches (e.g. generic PUA tags) are logged but don't quarantine
        return not is_high_severity, match_details

    def get_rule_count(self) -> int:
        return self._rule_count

    def is_available(self) -> bool:
        return YARA_AVAILABLE and self.rules is not None

    # ── Internal ────────────────────────────────────────────────────────────

    def _get_severity(self, match) -> str:
        """Extract severity from rule metadata, falling back to tags."""
        meta = dict(match.meta)

        # Check explicit severity field
        if "severity" in meta:
            return str(meta["severity"]).lower()

        # Check for severity keywords in description
        desc = str(meta.get("description", "")).lower()
        for tag in HIGH_SEVERITY_TAGS:
            if tag in desc:
                return tag

        # Check rule tags
        for tag in match.tags:
            if tag.lower() in HIGH_SEVERITY_TAGS:
                return tag.lower()

        return "medium"
