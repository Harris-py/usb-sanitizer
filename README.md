# USB Sanitizer

Raspberry Pi 4 kiosk that scans a USB drive and copies cleaned files to a second one.
It is controlled from a web dashboard, with an OLED, status LEDs and buttons.

## How it works

1. Choose the source and destination drives in the dashboard.
2. Files are checked with ClamAV, YARA rules and Linux-specific checks (`scanner/`).
3. Documents and archives are rebuilt without active content; blocked file types are not copied.
4. A report can be viewed or downloaded. An optional AI summary uses Groq.

## Set up on a Pi

The code expects to live in `/home/haris/usb_sanitizer`. For another user or folder, change the
paths in `config.py`, `usb_monitor.py`, `ai_assessment.py`, `systemd/`, `udev/`, `desktop/` and the install scripts.

```sh
git clone <this repo> /home/haris/usb_sanitizer
cd /home/haris/usb_sanitizer
bash fetch_rules.sh       # YARA rules, pinned to the versions on the original Pi
bash install_service.sh   # dashboard service, starts at boot
bash install_udev.sh      # USB detection
bash install_kiosk.sh     # desktop launchers
```

System packages and ClamAV setup are in [SETUP.md](SETUP.md); running and troubleshooting are in
[DEPLOYMENT.md](DEPLOYMENT.md). SETUP.md is the older guide: where the two differ, follow DEPLOYMENT.md.

For AI summaries, copy `usb-sanitizer.env.example` to `/etc/usb-sanitizer.env` (root only, mode 600) and add
your own key. Never commit the real file.

## Before using it on a shared network

The dashboard runs as root, listens on every network interface and has no login.
`SECRET_KEY` and `HOTSPOT_PASSWORD` in `config.py` are placeholders; change them.

## Files

| Path | Purpose |
| --- | --- |
| `run.py`, `main.py` | Start-up and scan pipeline |
| `config.py` | Paths, file policy, pins and network settings |
| `scanner/` | ClamAV, YARA, Linux checks and file rebuilding |
| `web/` | Dashboard and API |
| `hardware/` | OLED, LEDs and buttons |
| `usb_monitor.py`, `scripts/`, `udev/` | USB detection and mounting |
| `systemd/`, `desktop/` | Service, and launchers as installed on the Pi |

## Third-party rules

`fetch_rules.sh` downloads [Yara-Rules](https://github.com/Yara-Rules/rules) and
[signature-base](https://github.com/Neo23x0/signature-base). They keep their own licences and are not stored here.
