# USB Sanitizer — Setup, Install & Testing Guide

## 1. System Dependencies

```bash
sudo apt update && sudo apt upgrade -y

# Core tools
sudo apt install -y \
    clamav clamav-daemon clamav-freshclam \
    libreoffice-headless \
    p7zip-full \
    python3-pip \
    git

# Python packages
pip install \
    pycircl \
    yara-python \
    flask \
    flask-socketio \
    pyclamd \
    pikepdf \
    Pillow \
    luma.oled \
    rpi_ws281x \
    adafruit-circuitpython-neopixel \
    RPi.GPIO \
    qrcode \
    --break-system-packages
```

---

## 2. ClamAV Setup

```bash
# Update virus definitions
sudo freshclam

# Start the daemon (much faster than CLI)
sudo systemctl enable clamav-daemon
sudo systemctl start clamav-daemon

# Auto-update definitions daily
sudo systemctl enable clamav-freshclam
sudo systemctl start clamav-freshclam
```

---

## 3. YARA Rules — Community Signatures

These repos give you thousands of rules covering real malware families:

```bash
mkdir -p /home/pi/usb_sanitizer/rules

# Yara-Rules — large community ruleset
git clone https://github.com/Yara-Rules/rules.git \
    /home/pi/usb_sanitizer/rules/community

# Neo23x0 signature-base — Florian Roth's professional rules
# Covers APTs, ransomware, RATs, rootkits
git clone https://github.com/Neo23x0/signature-base.git \
    /home/pi/usb_sanitizer/rules/signature-base

# CAPE sandbox rules — covers modern malware families
git clone https://github.com/kevoreilly/CAPEv2.git \
    /tmp/cape && cp -r /tmp/cape/data/yara \
    /home/pi/usb_sanitizer/rules/cape

# Keep rules updated (add to cron)
# 0 3 * * * cd /home/pi/usb_sanitizer/rules/community && git pull
```

---

## 4. WiFi Hotspot Setup

```bash
sudo apt install -y hostapd dnsmasq

# /etc/hostapd/hostapd.conf
cat << 'EOF' | sudo tee /etc/hostapd/hostapd.conf
interface=wlan0
driver=nl80211
ssid=USBSanitizer
hw_mode=g
channel=6
wmm_enabled=0
macaddr_acl=0
auth_algs=1
ignore_broadcast_ssid=0
wpa=2
wpa_passphrase=cleandrive
wpa_key_mgmt=WPA-PSK
wpa_pairwise=TKIP
rsn_pairwise=CCMP
EOF

# /etc/dnsmasq.conf (append)
echo "interface=wlan0
dhcp-range=192.168.4.2,192.168.4.20,255.255.255.0,24h
address=/#/192.168.4.1" | sudo tee -a /etc/dnsmasq.conf

sudo systemctl enable hostapd dnsmasq
sudo systemctl start hostapd dnsmasq
```

---

## 5. USB Mount Setup (udev rules)

```bash
# Create mount points
sudo mkdir -p /mnt/source /mnt/destination

# /etc/udev/rules.d/99-usb-sanitizer.rules
cat << 'EOF' | sudo tee /etc/udev/rules.d/99-usb-sanitizer.rules
# First USB = source (dirty), mount read-only
ACTION=="add", KERNEL=="sda1", \
  RUN+="/bin/mount -o ro,noexec,nosuid /dev/sda1 /mnt/source"

# Second USB = destination (clean), mount read-write
ACTION=="add", KERNEL=="sdb1", \
  RUN+="/bin/mount -o rw /dev/sdb1 /mnt/destination"

# Unmount on removal
ACTION=="remove", KERNEL=="sda1", RUN+="/bin/umount /mnt/source"
ACTION=="remove", KERNEL=="sdb1", RUN+="/bin/umount /mnt/destination"
EOF

sudo udevadm control --reload-rules
```

---

## 6. Run on Boot (systemd)

```bash
cat << 'EOF' | sudo tee /etc/systemd/system/usb-sanitizer.service
[Unit]
Description=USB Sanitizer
After=network.target clamav-daemon.service

[Service]
Type=simple
User=root
WorkingDirectory=/home/pi/usb_sanitizer
ExecStart=/usr/bin/python3 /home/pi/usb_sanitizer/run.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl enable usb-sanitizer
sudo systemctl start usb-sanitizer
```

---

## 7. Testing Your Sanitizer

### Safe test first — EICAR

The EICAR test file is a safe, industry-standard string that every AV engine
flags as a virus. It is completely harmless.

```bash
# Download EICAR test file
curl -o /tmp/eicar.com https://www.eicar.org/download/eicar.com
# Also test inside a ZIP (ClamAV should scan inside archives)
curl -o /tmp/eicar.com.zip https://www.eicar.org/download/eicar.com.zip

# Put them on your test USB and run through the sanitizer
# You should see: Red LED + OLED alert + quarantine entry
```

### Real malware samples — for isolated testing only

These are legitimate threat intelligence sources used by CERTs and researchers.
**Only use these on the Pi sanitizer itself, never on a regular machine.**

**MalwareBazaar (abuse.ch)**
- URL: https://bazaar.abuse.ch
- Free API access, no account needed for basic queries
- Search by malware family, tag, file type
- Has: Emotet, Qakbot, IcedID, Cobalt Strike, ransomware loaders
- API example:
  ```bash
  curl -d 'query=get_taginfo&tag=ransomware&limit=10' \
       https://mb-api.abuse.ch/api/v1/
  ```

**theZoo (GitHub)**
- URL: https://github.com/ytisf/theZoo
- Password-protected ZIP archives of real malware
- Includes: WannaCry, Mirai, Stuxnet, Zeus, BlackEnergy, Carbanak
- Educational/research use — all samples are real and dangerous
  ```bash
  git clone https://github.com/ytisf/theZoo
  # Samples are in theZoo/malware/Binaries/
  # Each is a password-protected zip — password is in the README
  ```

**vx-underground**
- URL: https://www.vx-underground.org
- Massive archive — APTs, nation-state tools, commodity malware
- Useful for testing YARA rules against sophisticated samples

### What to test for specifically

| Test | Expected result |
|---|---|
| EICAR.com | ClamAV Layer 1: quarantined, Red LED |
| WannaCry .exe | ClamAV Layer 1: quarantined |
| Mirai binary | YARA Layer 2: matched Mirai rule |
| Word doc with macro | CDR Layer 3: macro stripped, file copied clean |
| PDF with JavaScript | CDR Layer 3: JS stripped, file copied clean |
| .exe renamed to .pdf | MIME type check catches it, blocked |
| ZIP containing EICAR | Archive unpacked, EICAR quarantined, ZIP rebuilt |
| Clean JPEG | All layers pass, image re-encoded, copied |

---

## 8. Project Directory Structure

```
/home/pi/usb_sanitizer/
├── run.py
├── main.py
├── config.py
├── logger.py
├── scanner/
│   ├── clam_scanner.py
│   ├── yara_scanner.py
│   └── cdr_processor.py
├── hardware/
│   └── controller.py
├── web/
│   └── server.py
├── rules/
│   ├── community/      ← Yara-Rules/rules
│   ├── signature-base/ ← Neo23x0
│   └── custom/         ← your own .yar files
└── logs/               ← auto-created
    └── session_*.jsonl
```
