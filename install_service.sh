#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="/home/haris/usb_sanitizer"
SYSTEMD_DIR="$PROJECT_DIR/systemd"
SERVICE_NAME="usb-sanitizer.service"
SERVICE_TEMPLATE="$SYSTEMD_DIR/$SERVICE_NAME"
SERVICE_TARGET="/etc/systemd/system/$SERVICE_NAME"

mkdir -p "$SYSTEMD_DIR"

if [[ ! -f "$SERVICE_TEMPLATE" ]]; then
  echo "Missing service template: $SERVICE_TEMPLATE"
  exit 1
fi

echo "Installing $SERVICE_NAME to $SERVICE_TARGET"
sudo install -m 0644 "$SERVICE_TEMPLATE" "$SERVICE_TARGET"

echo "Reloading systemd and enabling service"
sudo systemctl daemon-reload
sudo systemctl enable "$SERVICE_NAME"

cat <<'MSG'

Service installed and enabled.

Useful commands:
  sudo systemctl start usb-sanitizer.service
  sudo systemctl status usb-sanitizer.service --no-pager
  journalctl -u usb-sanitizer.service -f
  sudo systemctl restart usb-sanitizer.service
  sudo systemctl stop usb-sanitizer.service

Optional environment file:
  /etc/usb-sanitizer.env
Example content:
  GROQ_API_KEY=your_key_here

MSG
