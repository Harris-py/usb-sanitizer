#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="/home/haris/usb_sanitizer"
RULE_SRC="$PROJECT_DIR/udev/99-usb-sanitizer.rules"
RULE_DST="/etc/udev/rules.d/99-usb-sanitizer.rules"
HANDLER="$PROJECT_DIR/scripts/usb_event_handler.sh"

if [[ ! -f "$RULE_SRC" ]]; then
  echo "Missing udev rule template: $RULE_SRC"
  exit 1
fi

if [[ ! -f "$HANDLER" ]]; then
  echo "Missing udev handler: $HANDLER"
  exit 1
fi

echo "Making handler executable"
chmod +x "$HANDLER"

echo "Installing udev rule to $RULE_DST"
sudo install -m 0644 "$RULE_SRC" "$RULE_DST"

echo "Reloading udev rules"
sudo udevadm control --reload-rules
sudo udevadm control --reload

if [[ "${1:-}" == "--trigger-usb" ]]; then
  echo "Triggering existing USB partition add events (restricted trigger)"
  sudo udevadm trigger --subsystem-match=block --action=add --property-match=DEVTYPE=partition --property-match=ID_BUS=usb
else
  echo "Unplug and replug USB drives to test."
fi

cat <<'MSG'

Installed udev integration.

Manual test command:
  sudo /home/haris/usb_sanitizer/scripts/usb_event_handler.sh sdb1

Troubleshooting:
  tail -f /var/log/usb-sanitizer-udev.log
  lsblk -o NAME,SIZE,FSTYPE,LABEL,MOUNTPOINT,MODEL,TRAN
  curl http://127.0.0.1/api/usb

Optional restricted trigger (use only if needed):
  bash install_udev.sh --trigger-usb

MSG
