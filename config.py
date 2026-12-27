# ============================================================
# USB Sanitizer Configuration
# ============================================================

# ─────────────────────────────────────────────
# USB selection / mount settings
# These are now selected from the dashboard.
# Do NOT hardcode KINGSTON/CLEAN here anymore.
# ─────────────────────────────────────────────

SOURCE_MOUNT = None
DEST_MOUNT = None

# Used only if no second clean USB is selected.
LOCAL_OUTPUT_DIR = "/home/haris/usb_sanitizer/output"


# ─────────────────────────────────────────────
# Storage paths
# ─────────────────────────────────────────────

QUARANTINE_DIR = "/var/usb_sanitizer/quarantine"
LOG_DIR = "/var/usb_sanitizer/logs"


# ─────────────────────────────────────────────
# ClamAV
# ─────────────────────────────────────────────

CLAMAV_SOCKET = "/var/run/clamav/clamd.ctl"
CLAMAV_TIMEOUT = 60


# ─────────────────────────────────────────────
# YARA
# ─────────────────────────────────────────────

YARA_RULES_DIRS = [
    "/home/haris/usb_sanitizer/rules/signature-base/yara",
    "/home/haris/usb_sanitizer/rules/community",
]


# ─────────────────────────────────────────────
# Workflow behaviour
# ─────────────────────────────────────────────

REQUIRE_CONFIRM_BEFORE_CDR = True
AUTO_PRESCAN_ON_USB_CHANGE = False
AUTO_START_WHEN_TWO_USBS_CONNECTED = False

# Phase 10: USB auto-detection + udev integration.
AUTO_USB_MOUNT = True
AUTO_ASSIGN_USB_ROLES = False
AUTO_PRESCAN_WHEN_READY = False
SOURCE_AUTO_MOUNT = "/mnt/source"
DEST_AUTO_MOUNT = "/mnt/destination"

MAX_FILE_SIZE_MB = 500
RECURSIVE_ARCHIVES = True
AUTO_UPDATE_DEFS = False


# ─────────────────────────────────────────────
# Folder/file exclusions
# Prevent recursion and OS junk scanning
# ─────────────────────────────────────────────

EXCLUDE_DIRS = {
    "CLEAN",
    ".Spotlight-V100",
    ".fseventsd",
    ".Trashes",
    "__MACOSX",
    "System Volume Information",
    "$RECYCLE.BIN",
}

# macOS AppleDouble metadata files, e.g. ._file.zip
EXCLUDE_PREFIXES = ("._",)


# ─────────────────────────────────────────────
# File policy
# Unknown files should NOT be copied as-is.
# ─────────────────────────────────────────────

BLOCK_UNKNOWN_EXTENSIONS = True

# Definitely blocked executable/script/system extensions
BLOCKED_EXTENSIONS = {
    ".exe", ".dll", ".bat", ".cmd", ".com", ".msi", ".ps1",
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
    ".scr", ".pif", ".reg", ".inf", ".lnk", ".cpl",
    ".sys", ".drv", ".ocx", ".jar", ".class",
    ".elf", ".sh", ".run", ".bin", ".app", ".deb", ".rpm",
}

# Files that should go through CDR / reconstruction
CDR_EXTENSIONS = {
    ".pdf",
    ".doc", ".docx",
    ".xls", ".xlsx",
    ".ppt", ".pptx",
    ".odt", ".ods", ".odp",
    ".rtf",
    ".svg",
    ".html", ".htm",
    ".zip", ".rar", ".7z", ".tar", ".gz",
}

# Safe files that may be copied/re-encoded depending on pipeline logic
PASSTHROUGH_EXTENSIONS = {
    ".txt", ".csv", ".json", ".xml", ".yaml", ".yml",
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tiff",
    ".mp3", ".mp4", ".wav", ".flac", ".avi", ".mkv",
    ".md", ".log",
}

# Combined allowlist used by pre-scan/dashboard policy
ALLOWED_EXTENSIONS = CDR_EXTENSIONS | PASSTHROUGH_EXTENSIONS


# ─────────────────────────────────────────────
# GPIO LEDs
# ─────────────────────────────────────────────

GPIO_LED_IDLE = 17
GPIO_LED_SCANNING = 22
GPIO_LED_CLEAN = 27
GPIO_LED_THREAT = 24

GPIO_NEOPIXEL_PIN = 18
NEOPIXEL_COUNT = 10


# ─────────────────────────────────────────────
# Buttons
# ─────────────────────────────────────────────

GPIO_BTN_START = 5
GPIO_BTN_CANCEL = 6
GPIO_BTN_REPORT = 13
BUTTON_DEBOUNCE = 300


# ─────────────────────────────────────────────
# OLED
# ─────────────────────────────────────────────

OLED_I2C_ADDRESS = 0x3C
OLED_WIDTH = 128
OLED_HEIGHT = 64


# ─────────────────────────────────────────────
# Hotspot / network display
# ─────────────────────────────────────────────

HOTSPOT_SSID = "USBSanitizer"
HOTSPOT_PASSWORD = "cleandrive"

# This is your current Pi IP/dashboard IP.
# Later, if hotspot mode is enabled, this may become 192.168.4.1.
HOTSPOT_IP = "10.116.212.39"
HOTSPOT_CHANNEL = 6


# ─────────────────────────────────────────────
# Web server
# ─────────────────────────────────────────────

WEB_HOST = "0.0.0.0"
WEB_PORT = 80
SECRET_KEY = "change-this-in-production"


# ─────────────────────────────────────────────
# AI assessment / Groq
# Keep key in environment variable, not directly here.
# export GROQ_API_KEY="your_key"
# ─────────────────────────────────────────────

ENABLE_AI_ASSESSMENT = False
GROQ_MODEL = "llama-3.3-70b-versatile"


# ─────────────────────────────────────────────
# Threat feed settings
# These are for metadata/IOC feeds, not malware samples.
# ─────────────────────────────────────────────

ENABLE_THREAT_FEEDS = False
FEEDS_DIR = "/home/haris/usb_sanitizer/feeds"
