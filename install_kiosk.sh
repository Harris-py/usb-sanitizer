#!/usr/bin/env bash
set -euo pipefail

USER_HOME="/home/haris"
AUTOSTART_DIR="$USER_HOME/.config/autostart"
DESKTOP_DIR="$USER_HOME/Desktop"
URL="http://127.0.0.1"

mkdir -p "$AUTOSTART_DIR"
mkdir -p "$DESKTOP_DIR"

detect_browser() {
  if command -v firefox >/dev/null 2>&1; then
    echo "firefox"
    return 0
  fi
  if command -v firefox-esr >/dev/null 2>&1; then
    echo "firefox-esr"
    return 0
  fi
  if command -v chromium-browser >/dev/null 2>&1; then
    echo "chromium-browser"
    return 0
  fi
  if command -v chromium >/dev/null 2>&1; then
    echo "chromium"
    return 0
  fi
  return 1
}

detect_log_terminal() {
  if command -v lxterminal >/dev/null 2>&1; then
    echo "lxterminal -e"
    return 0
  fi
  if command -v xterm >/dev/null 2>&1; then
    echo "xterm -e"
    return 0
  fi
  return 1
}

BROWSER_BIN=""
if BROWSER_BIN="$(detect_browser)"; then
  echo "Detected browser: $BROWSER_BIN"
else
  echo "No supported browser found."
  echo "Install one of:"
  echo "  sudo apt install firefox"
  echo "  sudo apt install firefox-esr"
  echo "  sudo apt install chromium-browser"
  exit 1
fi

if [[ "$BROWSER_BIN" == "firefox" || "$BROWSER_BIN" == "firefox-esr" ]]; then
  BROWSER_KIOSK_CMD="$BROWSER_BIN --kiosk $URL"
  BROWSER_NORMAL_CMD="$BROWSER_BIN $URL"
else
  BROWSER_KIOSK_CMD="$BROWSER_BIN --kiosk --noerrdialogs --disable-infobars --disable-session-crashed-bubble $URL"
  BROWSER_NORMAL_CMD="$BROWSER_BIN $URL"
fi

# Wait for backend HTTP response before opening the dashboard.
WAIT_FOR_BACKEND_CMD="URL=$URL; if command -v curl >/dev/null 2>&1; then until curl -fsS --max-time 2 \"\$URL\" >/dev/null 2>&1; do sleep 1; done; elif command -v wget >/dev/null 2>&1; then until wget -q --spider --timeout=2 \"\$URL\" >/dev/null 2>&1; do sleep 1; done; else sleep 10; fi"

LOG_TERM_PREFIX=""
if LOG_TERM_PREFIX="$(detect_log_terminal)"; then
  LOGS_EXEC="$LOG_TERM_PREFIX journalctl -u usb-sanitizer.service -f"
  LOGS_TERMINAL="false"
else
  LOGS_EXEC="sh -c \"echo 'No terminal emulator found (lxterminal/xterm).'; read -p 'Press Enter to close...'\""
  LOGS_TERMINAL="true"
fi

AUTOSTART_DEFAULT="$AUTOSTART_DIR/usb-sanitizer.desktop"
cat > "$AUTOSTART_DEFAULT" <<EOF
[Desktop Entry]
Type=Application
Name=USB Sanitizer Dashboard
Exec=sh -c "$WAIT_FOR_BACKEND_CMD; exec $BROWSER_NORMAL_CMD"
Terminal=false
X-GNOME-Autostart-enabled=true
EOF
chmod +x "$AUTOSTART_DEFAULT"

AUTOSTART_KIOSK_DISABLED="$AUTOSTART_DIR/usb-sanitizer-kiosk.desktop.disabled"
cat > "$AUTOSTART_KIOSK_DISABLED" <<EOF
[Desktop Entry]
Type=Application
Name=USB Sanitizer Kiosk (Disabled)
Exec=sh -c "$WAIT_FOR_BACKEND_CMD; exec $BROWSER_KIOSK_CMD"
Terminal=false
X-GNOME-Autostart-enabled=false
EOF

# Remove legacy enabled kiosk autostart file if present.
rm -f "$AUTOSTART_DIR/usb-sanitizer-kiosk.desktop"

AUTOSTART_LOGS_DISABLED="$AUTOSTART_DIR/usb-sanitizer-logs.desktop.disabled"
cat > "$AUTOSTART_LOGS_DISABLED" <<'EOF'
[Desktop Entry]
Type=Application
Name=USB Sanitizer Logs (Disabled)
Exec=lxterminal -e journalctl -u usb-sanitizer.service -f
Terminal=false
X-GNOME-Autostart-enabled=false
EOF

DASHBOARD_DESKTOP="$DESKTOP_DIR/USB-Sanitizer-Dashboard.desktop"
cat > "$DASHBOARD_DESKTOP" <<EOF
[Desktop Entry]
Type=Application
Name=USB Sanitizer Dashboard
Exec=$BROWSER_NORMAL_CMD
Terminal=false
EOF

LOGS_DESKTOP="$DESKTOP_DIR/USB-Sanitizer-Logs.desktop"
cat > "$LOGS_DESKTOP" <<EOF
[Desktop Entry]
Type=Application
Name=USB Sanitizer Logs
Exec=$LOGS_EXEC
Terminal=$LOGS_TERMINAL
EOF

START_DESKTOP="$DESKTOP_DIR/Start-USB-Sanitizer.desktop"
cat > "$START_DESKTOP" <<'EOF'
[Desktop Entry]
Type=Application
Name=Start USB Sanitizer
Exec=sh -c "sudo systemctl restart usb-sanitizer.service; sudo systemctl status usb-sanitizer.service --no-pager; read -p 'Press Enter to close...'"
Terminal=true
EOF

STOP_DESKTOP="$DESKTOP_DIR/Stop-USB-Sanitizer.desktop"
cat > "$STOP_DESKTOP" <<'EOF'
[Desktop Entry]
Type=Application
Name=Stop USB Sanitizer
Exec=sh -c "sudo systemctl stop usb-sanitizer.service; sudo systemctl status usb-sanitizer.service --no-pager; read -p 'Press Enter to close...'"
Terminal=true
EOF

chmod +x "$DESKTOP_DIR"/*.desktop

cat <<MSG

Kiosk/autostart installed:
  $AUTOSTART_DEFAULT

Optional disabled kiosk autostart template:
  $AUTOSTART_KIOSK_DISABLED

Desktop launchers created:
  $DASHBOARD_DESKTOP
  $LOGS_DESKTOP
  $START_DESKTOP
  $STOP_DESKTOP

Optional disabled logs autostart template:
  $AUTOSTART_LOGS_DISABLED

MSG
