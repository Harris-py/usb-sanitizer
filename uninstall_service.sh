#!/usr/bin/env bash
set -euo pipefail

SERVICE_NAME="usb-sanitizer.service"
SERVICE_TARGET="/etc/systemd/system/$SERVICE_NAME"

echo "Stopping service (if running)"
sudo systemctl stop "$SERVICE_NAME" 2>/dev/null || true

echo "Disabling service (if enabled)"
sudo systemctl disable "$SERVICE_NAME" 2>/dev/null || true

if [[ -f "$SERVICE_TARGET" ]]; then
  echo "Removing $SERVICE_TARGET"
  sudo rm -f "$SERVICE_TARGET"
else
  echo "Service file not present: $SERVICE_TARGET"
fi

echo "Reloading systemd"
sudo systemctl daemon-reload

cat <<'MSG'

usb-sanitizer.service uninstalled from systemd.
Project files were not removed.

Note:
  /etc/usb-sanitizer.env was not deleted automatically.

MSG
