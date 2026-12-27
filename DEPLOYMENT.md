# USB Sanitizer Deployment (Phase 10)

Phase 9/10 adds:

- systemd boot service for backend startup
- dashboard autostart on desktop login (normal window by default, optional kiosk)
- desktop launchers for dashboard/logs/start/stop controls
- optional secure environment file for Groq API key
- udev USB auto-detection hook for `/mnt/source` and `/mnt/destination`

## Install Backend Service

```bash
cd /home/haris/usb_sanitizer
bash install_service.sh
sudo systemctl start usb-sanitizer.service
```

## Install udev USB Integration

```bash
cd /home/haris/usb_sanitizer
bash install_udev.sh
```

Optional restricted trigger (instead of unplug/replug):

```bash
bash install_udev.sh --trigger-usb
```

## Check Service

```bash
sudo systemctl status usb-sanitizer.service --no-pager
```

## View Logs

```bash
journalctl -u usb-sanitizer.service -f
```

Udev handler log:

```bash
tail -f /var/log/usb-sanitizer-udev.log
```

## Restart

```bash
sudo systemctl restart usb-sanitizer.service
```

## Stop

```bash
sudo systemctl stop usb-sanitizer.service
```

## Disable/Uninstall Service

```bash
bash uninstall_service.sh
```

## Uninstall udev Integration

```bash
cd /home/haris/usb_sanitizer
bash uninstall_udev.sh
```

## Install Kiosk + Desktop Launchers

```bash
bash install_kiosk.sh
```

Firefox is now preferred for kiosk/desktop launchers on Raspberry Pi because Chromium has shown laggy performance. Chromium remains a fallback if Firefox is not installed.

This creates:

- `~/.config/autostart/usb-sanitizer.desktop` (default, normal Firefox window)
- `~/.config/autostart/usb-sanitizer-kiosk.desktop.disabled` (optional kiosk template)
- `~/Desktop/USB-Sanitizer-Dashboard.desktop`
- `~/Desktop/USB-Sanitizer-Logs.desktop`
- `~/Desktop/Start-USB-Sanitizer.desktop`
- `~/Desktop/Stop-USB-Sanitizer.desktop`

To switch autostart back to kiosk/fullscreen mode, edit the autostart `Exec=` command and add `--kiosk` to Firefox.

## Reboot Test

```bash
sudo reboot
```

Expected after reboot:

- backend service starts automatically
- OLED initializes
- dashboard opens automatically in a normal window (default)
- USB selection page appears

## Safe Manual udev Handler Test

```bash
sudo /home/haris/usb_sanitizer/scripts/usb_event_handler.sh sdb1
```

## USB Auto-detection Test

```bash
# 1) Unplug USB drives
# 2) Plug source USB
# 3) Plug destination USB
curl http://localhost/api/usb
```

## Troubleshooting Commands

```bash
tail -f /var/log/usb-sanitizer-udev.log
lsblk -o NAME,SIZE,FSTYPE,LABEL,MOUNTPOINT,MODEL,TRAN
curl http://127.0.0.1/api/usb
```

## Set Groq API Key Safely

Do not hardcode keys in source files.

```bash
sudo nano /etc/usb-sanitizer.env
```

Add:

```bash
GROQ_API_KEY=your_new_key_here
```

Important for systemd `EnvironmentFile`: do **not** use `export` in `/etc/usb-sanitizer.env`.
Use plain `KEY=value` lines only.

Set permissions and restart service:

```bash
sudo chmod 600 /etc/usb-sanitizer.env
sudo chown root:root /etc/usb-sanitizer.env
sudo systemctl daemon-reload
sudo systemctl restart usb-sanitizer.service
```

If starting manually instead of systemd:

```bash
export GROQ_API_KEY=your_new_key_here
sudo -E python3 run.py
```
