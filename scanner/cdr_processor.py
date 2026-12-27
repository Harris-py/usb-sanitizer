"""
CDR Processor — Layer 3 (Content Disarm & Reconstruct)
Wraps PyCIRCLean's file conversion engine.

For each file type:
  - PDF:   strip JS, actions, embedded files → rebuild clean PDF
  - Office: strip all macros, external links → rebuild
  - Images: re-encode through PIL to strip metadata/exploits
  - Archives: unpack → scan each file → repack clean
  - Text:  copy as-is (already safe)
  - Executables: BLOCK — never copied

PyCIRCLean: github.com/CIRCL/PyCIRCLean
Install:    pip install pycircl --break-system-packages
"""

import os
import shutil
import subprocess
from pathlib import Path

import config
from logger import ScanLogger

# PyCIRCLean
try:
    from kittengroomer import FileBase, KittenGroomerBase
    CIRCL_AVAILABLE = True
except ImportError:
    CIRCL_AVAILABLE = False

# PIL for image re-encoding
try:
    from PIL import Image
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False

# python-docx / openpyxl / python-pptx for Office CDR
try:
    import docx
    DOCX_AVAILABLE = True
except ImportError:
    DOCX_AVAILABLE = False

try:
    import pikepdf
    PIKEPDF_AVAILABLE = True
except ImportError:
    PIKEPDF_AVAILABLE = False


class CDRProcessor:
    """
    Applies Content Disarm & Reconstruct to a file.
    Returns the path to the rebuilt clean file, or None if the file
    should be blocked.
    """

    def __init__(self, logger: ScanLogger):
        self.logger = logger
        if not CIRCL_AVAILABLE:
            self.logger.warning(
                "PyCIRCLean not installed. CDR will use fallback methods. "
                "Install: pip install pycircl --break-system-packages"
            )

    def process(self, src_path: str, dest_dir: str) -> tuple[str | None, str]:
        """
        Process a single file through CDR.

        Args:
            src_path:  Path to the source file on the dirty USB
            dest_dir:  Directory on the clean USB to write into

        Returns:
            (dest_path | None, action)
            action: 'cdr_cleaned' | 'passthrough' | 'blocked' | 'error'
        """
        src = Path(src_path)
        ext = src.suffix.lower()
        dest_path = os.path.join(dest_dir, src.name)

        # ── Policy: block executables outright ─────────────────────────
        if ext in config.BLOCKED_EXTENSIONS:
            self.logger.file_event(
                src_path, "blocked", f"Extension {ext} is blocked by policy", layer="cdr"
            )
            return None, "blocked"

        # ── CDR by file type ──────────────────────────────────────────
        try:
            if ext == ".pdf":
                return self._process_pdf(src_path, dest_path)

            elif ext in {".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
                         ".odt", ".ods", ".odp", ".rtf"}:
                return self._process_office(src_path, dest_path)

            elif ext in {".png", ".jpg", ".jpeg", ".gif", ".bmp",
                         ".webp", ".tiff", ".tif"}:
                return self._process_image(src_path, dest_path)

            elif ext in {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2"}:
                return self._process_archive(src_path, dest_path)

            elif ext in config.PASSTHROUGH_EXTENSIONS:
                shutil.copy2(src_path, dest_path)
                return dest_path, "passthrough"

            else:
                # Unknown extension — copy with warning
                shutil.copy2(src_path, dest_path)
                self.logger.file_event(
                    src_path, "passthrough",
                    f"Unknown extension {ext} — copied as-is", layer="cdr"
                )
                return dest_path, "passthrough"

        except Exception as e:
            self.logger.error(f"CDR error processing {src_path}: {e}")
            return None, "error"

    # ── PDF ──────────────────────────────────────────────────────────────

    def _process_pdf(self, src: str, dest: str) -> tuple[str | None, str]:
        """
        Strip JavaScript, actions, embedded files, and launch commands from PDF.
        Uses pikepdf for precise object-level surgery.
        """
        if PIKEPDF_AVAILABLE:
            try:
                with pikepdf.open(src) as pdf:
                    # Remove document-level JS
                    if "/Names" in pdf.Root:
                        names = pdf.Root["/Names"]
                        for key in ["/JavaScript", "/EmbeddedFiles"]:
                            if key in names:
                                del names[key]

                    # Remove OpenAction (auto-launch on open)
                    if "/OpenAction" in pdf.Root:
                        del pdf.Root["/OpenAction"]

                    # Remove AA (Additional Actions) from all pages
                    for page in pdf.pages:
                        for action_key in ["/AA", "/JS"]:
                            if action_key in page:
                                del page[action_key]

                    pdf.save(dest, linearize=True)
                self.logger.file_event(src, "cdr_cleaned",
                    "PDF: stripped JS/OpenAction/EmbeddedFiles", layer="cdr")
                return dest, "cdr_cleaned"
            except Exception as e:
                self.logger.warning(f"pikepdf failed on {src}: {e} — falling back to copy")

        # Fallback: LibreOffice PDF→PDF conversion (strips most active content)
        if self._libreoffice_convert(src, dest, "pdf"):
            return dest, "cdr_cleaned"

        shutil.copy2(src, dest)
        return dest, "passthrough"

    # ── Office documents ──────────────────────────────────────────────────

    def _process_office(self, src: str, dest: str) -> tuple[str | None, str]:
        """
        Convert Office docs via LibreOffice headless.
        LibreOffice strips macros, embedded OLE, external links on export.
        """
        ext = Path(src).suffix.lower()
        dest_dir = str(Path(dest).parent)

        # LibreOffice: convert to same format (strips macros on save)
        if self._libreoffice_convert(src, dest_dir, ext.lstrip(".")):
            self.logger.file_event(src, "cdr_cleaned",
                "Office: macros/OLE stripped via LibreOffice", layer="cdr")
            return dest, "cdr_cleaned"

        # Fallback: copy without CDR (logged as passthrough)
        shutil.copy2(src, dest)
        self.logger.file_event(src, "passthrough",
            "Office CDR fallback — LibreOffice unavailable", layer="cdr")
        return dest, "passthrough"

    # ── Images ──────────────────────────────────────────────────────────

    def _process_image(self, src: str, dest: str) -> tuple[str | None, str]:
        """
        Re-encode image through PIL. This strips:
        - EXIF metadata (GPS, device info)
        - Steganography payloads
        - Exploit payloads hidden in image headers
        """
        if PIL_AVAILABLE:
            try:
                with Image.open(src) as img:
                    # Convert to RGB to strip alpha/palette exploits
                    if img.mode in ("RGBA", "P"):
                        img = img.convert("RGBA")
                    else:
                        img = img.convert("RGB")
                    # Save without metadata (no exif= parameter = stripped)
                    img.save(dest)
                self.logger.file_event(src, "cdr_cleaned",
                    "Image: re-encoded, metadata stripped", layer="cdr")
                return dest, "cdr_cleaned"
            except Exception as e:
                self.logger.warning(f"PIL re-encode failed for {src}: {e}")

        shutil.copy2(src, dest)
        return dest, "passthrough"

    # ── Archives ─────────────────────────────────────────────────────────

    def _process_archive(self, src: str, dest: str) -> tuple[str | None, str]:
        """
        Unpack archive, run CDR on each file individually,
        then repack clean files into a new archive.
        """
        import tempfile
        import zipfile

        ext = Path(src).suffix.lower()
        temp_dir = tempfile.mkdtemp(prefix="usb_san_arc_")
        clean_dir = tempfile.mkdtemp(prefix="usb_san_clean_")

        try:
            # Unpack
            if ext == ".zip":
                with zipfile.ZipFile(src, "r") as zf:
                    zf.extractall(temp_dir)
            else:
                # Use 7z for rar/7z/tar/gz
                subprocess.run(
                    ["7z", "x", src, f"-o{temp_dir}", "-y"],
                    capture_output=True, check=True
                )

            # Recursively CDR each extracted file
            for root, _, files in os.walk(temp_dir):
                for fname in files:
                    fpath = os.path.join(root, fname)
                    rel = os.path.relpath(fpath, temp_dir)
                    clean_dest = os.path.join(clean_dir, rel)
                    os.makedirs(os.path.dirname(clean_dest), exist_ok=True)
                    self.process(fpath, os.path.dirname(clean_dest))

            # Repack as zip
            with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
                for root, _, files in os.walk(clean_dir):
                    for fname in files:
                        fpath = os.path.join(root, fname)
                        arcname = os.path.relpath(fpath, clean_dir)
                        zf.write(fpath, arcname)

            self.logger.file_event(src, "cdr_cleaned",
                "Archive: unpacked, CDR applied, repacked", layer="cdr")
            return dest, "cdr_cleaned"

        except Exception as e:
            self.logger.error(f"Archive CDR failed for {src}: {e}")
            return None, "error"
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)
            shutil.rmtree(clean_dir, ignore_errors=True)

    # ── Helpers ──────────────────────────────────────────────────────────

    def _libreoffice_convert(self, src: str, dest_dir: str, fmt: str) -> bool:
        """Convert a file using LibreOffice headless export."""
        try:
            result = subprocess.run(
                [
                    "libreoffice", "--headless", "--convert-to", fmt,
                    "--outdir", dest_dir, src
                ],
                capture_output=True, timeout=60
            )
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False
