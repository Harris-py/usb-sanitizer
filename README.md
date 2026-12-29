# USB Sanitizer

A Raspberry Pi that scans an unknown USB drive and copies cleaned files to a second one.

[![USB Sanitizer front page](docs/images/cover.webp)](https://harris-py.github.io/projects/usb-sanitizer.html)

![The dashboard after a scan, with demo files](docs/images/dashboard.webp)

*The dashboard after a scan, with demo files.*

## How it works

1. **Choose** the source and destination drives in the web dashboard.
2. **Scan.** ClamAV, YARA rules and Linux checks look at every file.
3. **Clean.** PDFs lose scripts and hidden attachments. Office files are rebuilt without macros. Programs, suspicious files and anything it cannot clean are not copied.
4. **Report.** Read or download what was cleaned, blocked or flagged. An optional AI summary uses Groq.

A small screen, lights and buttons show progress on the device.

**Built with** Python, Flask, ClamAV, YARA and Raspberry Pi 4.

## Run it

Needs a Raspberry Pi. Install the system packages in [SETUP.md](SETUP.md) first.

```sh
git clone https://github.com/Harris-py/usb-sanitizer.git /home/haris/usb_sanitizer
cd /home/haris/usb_sanitizer
bash fetch_rules.sh       # YARA rules, pinned versions
bash install_service.sh   # dashboard service, starts at boot
bash install_udev.sh      # USB detection
bash install_kiosk.sh     # desktop launchers
sudo systemctl start usb-sanitizer.service
```

The code expects the folder `/home/haris/usb_sanitizer`. For another user or folder, change the paths in `config.py`, `usb_monitor.py`, `ai_assessment.py`, `systemd/`, `udev/`, `desktop/` and the install scripts.

For AI summaries, copy `usb-sanitizer.env.example` to `/etc/usb-sanitizer.env` (root only, mode 600) and add your own key. Never commit the real file.

Running and troubleshooting are in [DEPLOYMENT.md](DEPLOYMENT.md). Where it differs from SETUP.md, follow DEPLOYMENT.md.

## Limits

- No scanner catches everything. Pictures, text, audio and video that pass the scan are copied without being rebuilt.
- The dashboard runs as root, listens on every network interface and has no login. Do not use it on a shared network as it is.
- `SECRET_KEY` and `HOTSPOT_PASSWORD` in `config.py` are placeholders. Change them.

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

## Credits

`fetch_rules.sh` downloads [Yara-Rules](https://github.com/Yara-Rules/rules) and [signature-base](https://github.com/Neo23x0/signature-base). They keep their own licences and are not stored here.
