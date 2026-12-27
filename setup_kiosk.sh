#!/bin/bash
# ─────────────────────────────────────────────────────────
#  USB Sanitizer — GUI Kiosk Setup
#  Run once after flashing Raspberry Pi OS Desktop (64-bit)
# ─────────────────────────────────────────────────────────

# 1. Hide the mouse cursor when idle
sudo apt install -y unclutter

# 2. Disable screen blanking and screensaver
mkdir -p /home/pi/.config/lxsession/LXDE-pi
cat > /home/pi/.config/lxsession/LXDE-pi/autostart << 'EOF'
@lxpanel --profile LXDE-pi
@pcmanfm --desktop --profile LXDE-pi
@xscreensaver -no-splash

# Disable screen blanking
@xset s off
@xset -dpms
@xset s noblank

# Hide mouse cursor after 3 seconds of inactivity
@unclutter -idle 3

# Open dashboard fullscreen in Chromium kiosk mode
@chromium-browser \
  --kiosk \
  --noerrdialogs \
  --disable-infobars \
  --no-first-run \
  --disable-translate \
  --disable-features=TranslateUI \
  --disable-session-crashed-bubble \
  --disable-restore-session-state \
  --app=http://localhost
EOF

# 3. Auto-login to desktop (no password prompt on boot)
sudo raspi-config nonint do_boot_behaviour B4

# 4. Set desktop wallpaper to plain dark background
mkdir -p /home/pi/.config/pcmanfm/LXDE-pi
cat > /home/pi/.config/pcmanfm/LXDE-pi/desktop-items-0.conf << 'EOF'
[*]
wallpaper_mode=color
desktop_bg=#0f1117
desktop_fg=#e2e8f0
desktop_shadow=#0f1117
show_documents=0
show_trash=0
show_mounts=0
EOF

# 5. Remove desktop icons and taskbar for clean kiosk look
cat > /home/pi/.config/lxpanel/LXDE-pi/panels/panel << 'EOF'
# Empty panel config — hides the taskbar
Global {
  edge=bottom
  autohide=1
  heightwhenpanelhidden=1
}
EOF

echo "Kiosk setup complete. Reboot to apply."
echo "Dashboard will open automatically at http://localhost"
