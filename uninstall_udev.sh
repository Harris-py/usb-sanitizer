#!/usr/bin/env bash
set -euo pipefail

RULE_DST="/etc/udev/rules.d/99-usb-sanitizer.rules"

if [[ -f "$RULE_DST" ]]; then
  echo "Removing $RULE_DST"
  sudo rm -f "$RULE_DST"
else
  echo "Rule not found at $RULE_DST (already removed)"
fi

echo "Reloading udev rules"
sudo udevadm control --reload-rules
sudo udevadm control --reload

echo "USB sanitizer udev integration removed (project files kept)."
