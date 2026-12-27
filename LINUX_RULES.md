# Linux Malware YARA Rules — Setup Guide

## What to Clone

These repos have the best Linux/ELF-specific YARA coverage:

```bash
RULES_DIR=/home/pi/usb_sanitizer/rules

# 1. Neo23x0 signature-base — professional rules, updated frequently
#    Covers: Linux backdoors, miners, Mirai variants, APT tools
git clone https://github.com/Neo23x0/signature-base.git \
    $RULES_DIR/signature-base

# 2. Elastic Security detection rules
#    Very high quality, covers modern Linux malware families
git clone https://github.com/elastic/detection-rules.git \
    $RULES_DIR/elastic

# 3. ReversingLabs YARA rules — ELF malware focused
git clone https://github.com/reversinglabs/reversinglabs-yara-rules.git \
    $RULES_DIR/reversinglabs

# 4. Malpedia YARA — comprehensive family coverage
#    (requires free account at malpedia.caad.fkie.fraunhofer.de)
# git clone https://github.com/malpedia/signator-rules $RULES_DIR/malpedia

# 5. Keep updated weekly
cat > /etc/cron.weekly/update-yara-rules << 'EOF'
#!/bin/bash
for dir in /home/pi/usb_sanitizer/rules/*/; do
    [ -d "$dir/.git" ] && git -C "$dir" pull --quiet
done
EOF
chmod +x /etc/cron.weekly/update-yara-rules
```

---

## Linux Malware Families These Rules Cover

| Family | Type | Why it matters for USB |
|---|---|---|
| **Mirai** | IoT worm | ARM/MIPS ELF, spreads via USB on compromised devices |
| **XorDDoS** | DDoS bot | ARM64 ELF, commonly found on infected USBs |
| **Tsunami / Kaiten** | IRC bot | ELF, over a decade old but still circulating |
| **Gafgyt / Bashlite** | DDoS bot | ARM ELF, targets Linux embedded devices |
| **Symbiote** | Rootkit | Injects into running processes, extremely hard to detect |
| **BPFDoor** | Backdoor | Uses Linux BPF for covert C2, state-actor tool |
| **Orbit** | Rootkit | Intercepts libc functions, credential theft |
| **Carbanak / FIN7** | APT | Linux variants target financial systems |
| **Bundlore** | Adware/dropper | macOS + Linux variants |
| **Cryptominers** | Resource abuse | XMRig and variants, extremely common |

---

## Linux-Specific ClamAV Signatures

ClamAV has Linux signatures but they need enabling:

```bash
# Check which Linux signatures are loaded
clamscan --debug /dev/null 2>&1 | grep -i "linux"

# Update and check for Linux.* detections
freshclam
grep "Linux\." /var/lib/clamav/*.ndb 2>/dev/null | head -20

# ClamAV detects these Linux families natively:
# Linux.Mirai, Linux.Tsunami, Linux.Gafgyt, Linux.XorDDoS
# Linux.Groundhog, Linux.Cdorked, Linux.Rst, Linux.Kaiten
```

---

## Testing Linux Malware Detection

### Safe ELF test (no actual malware)

```bash
# Create a benign ELF with Mirai-like strings to test detection
cat > /tmp/test_elf_strings.c << 'EOF'
// Test file — contains strings that match malware signatures
// This is NOT malware, it is a detection test
int main() {
    // These strings trigger the Linux scanner
    const char *s1 = "MIRAI";
    const char *s2 = "stratum+tcp://pool.minexmr.com";
    const char *s3 = "bash -i >& /dev/tcp/";
    return 0;
}
EOF
gcc -o /tmp/test_elf_strings /tmp/test_elf_strings.c
# Put test_elf_strings on a USB and run through sanitizer
# Expected: Layer 1b catches it → Red LED → quarantined
```

### Real Linux malware samples (research only)

```bash
# MalwareBazaar — search for Linux ELF samples
curl -s -d 'query=get_taginfo&tag=ELF&limit=5' \
     https://mb-api.abuse.ch/api/v1/ | python3 -m json.tool

# theZoo — has Mirai source + compiled binaries
# github.com/ytisf/theZoo → malware/Binaries/Mirai

# vx-underground Linux samples
# https://vx-underground.org/samples.html → filter by Linux

# Hybrid Analysis — submit sample, get YARA matches back
# https://www.hybrid-analysis.com
```

### What each test should trigger

| Sample | Expected layer | Expected result |
|---|---|---|
| ELF with `stratum+tcp` strings | Layer 1b (Linux) | Quarantined as miner |
| ELF with UPX packing | Layer 1b (Linux) | Flagged, warning in log |
| Shell script with `wget \| bash` | Layer 1b (Linux) | Quarantined as malicious_script |
| Script with base64 decode pipe | Layer 1b (Linux) | Quarantined |
| Mirai binary | ClamAV + YARA | Quarantined at Layer 1a |
| SUID binary on USB | Layer 1b | Warning logged, not quarantined |
| XMRig miner binary | ClamAV or YARA | Quarantined |
