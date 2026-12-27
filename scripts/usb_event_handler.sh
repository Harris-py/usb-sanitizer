#!/usr/bin/env bash
set -u

LOG_FILE="/var/log/usb-sanitizer-udev.log"
SOURCE_MOUNT="/mnt/source"
DEST_MOUNT="/mnt/destination"

log() {
  local msg="$1"
  printf '%s [usb_event_handler] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

is_protected_mount() {
  local mp="$1"
  case "$mp" in
    /|/boot|/boot/firmware|/home|/home/*|/var|/var/*|/tmp|/tmp/*)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

DEVICE_NAME="${1:-}"
if [[ -z "$DEVICE_NAME" ]]; then
  log "No device argument received"
  exit 0
fi

if [[ ! "$DEVICE_NAME" =~ ^sd[a-z][0-9]+$ ]]; then
  log "Ignoring non-target device name: $DEVICE_NAME"
  exit 0
fi

DEV_PATH="/dev/$DEVICE_NAME"
if [[ ! -b "$DEV_PATH" ]]; then
  log "Device path not found: $DEV_PATH"
  exit 0
fi

log "Received add event for $DEV_PATH"

# Wait briefly so udev/blkid settles filesystem metadata.
sleep 2

# Never remount if the partition is already mounted anywhere.
EXISTING_MOUNTS="$(findmnt -rn -S "$DEV_PATH" -o TARGET 2>/dev/null || true)"
if [[ -n "$EXISTING_MOUNTS" ]]; then
  log "$DEV_PATH already mounted at: ${EXISTING_MOUNTS//$'\n'/, } (skipping remount)"
  exit 0
fi

PARENT_NAME="$(lsblk -no PKNAME "$DEV_PATH" 2>/dev/null | head -n1 | tr -d '[:space:]')"
if [[ -z "$PARENT_NAME" ]]; then
  log "Unable to resolve parent disk for $DEV_PATH"
  exit 0
fi

PARENT_PATH="/dev/$PARENT_NAME"
if [[ ! -b "$PARENT_PATH" ]]; then
  log "Parent path not found: $PARENT_PATH"
  exit 0
fi

TRANSPORT="$(lsblk -no TRAN "$PARENT_PATH" 2>/dev/null | head -n1 | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
if [[ "$TRANSPORT" != "usb" ]]; then
  log "Skipping non-USB device $DEV_PATH (parent=$PARENT_PATH, tran=${TRANSPORT:-unknown})"
  exit 0
fi

while IFS= read -r mp; do
  [[ -z "$mp" ]] && continue
  if is_protected_mount "$mp"; then
    log "Skipping protected/system mount for $DEV_PATH at $mp"
    exit 0
  fi
done < <(lsblk -nr -o MOUNTPOINT "$DEV_PATH" 2>/dev/null)

mkdir -p "$SOURCE_MOUNT" "$DEST_MOUNT"

SOURCE_ASSIGNED="$(findmnt -rn -T "$SOURCE_MOUNT" -o SOURCE 2>/dev/null || true)"
DEST_ASSIGNED="$(findmnt -rn -T "$DEST_MOUNT" -o SOURCE 2>/dev/null || true)"

if [[ "$SOURCE_ASSIGNED" == "$DEV_PATH" || "$DEST_ASSIGNED" == "$DEV_PATH" ]]; then
  log "$DEV_PATH already assigned to sanitizer mountpoint"
  exit 0
fi

TARGET=""
MODE=""
if [[ -z "$SOURCE_ASSIGNED" ]]; then
  TARGET="$SOURCE_MOUNT"
  MODE="source"
elif [[ -z "$DEST_ASSIGNED" ]]; then
  TARGET="$DEST_MOUNT"
  MODE="destination"
else
  log "Both sanitizer mountpoints already assigned (source=$SOURCE_ASSIGNED, destination=$DEST_ASSIGNED). Skipping $DEV_PATH"
  exit 0
fi

if mountpoint -q "$TARGET"; then
  log "Target mountpoint already mounted: $TARGET"
  exit 0
fi

FSTYPE="$(lsblk -no FSTYPE "$DEV_PATH" 2>/dev/null | head -n1 | tr -d '[:space:]')"
if [[ -z "$FSTYPE" ]]; then
  log "Filesystem type unknown for $DEV_PATH; mount -t auto will be attempted"
fi

BASE_OPTS="nosuid,nodev,noexec"
if [[ "$MODE" == "source" ]]; then
  RW_OPTS="ro"
else
  RW_OPTS="rw"
fi

case "${FSTYPE,,}" in
  vfat|fat|exfat|ntfs|ntfs3)
    MOUNT_OPTS="$RW_OPTS,$BASE_OPTS,uid=1000,gid=1000,umask=022"
    ;;
  ext2|ext3|ext4)
    MOUNT_OPTS="$RW_OPTS,$BASE_OPTS"
    ;;
  *)
    MOUNT_OPTS="$RW_OPTS,$BASE_OPTS"
    ;;
esac

if mount -o "$MOUNT_OPTS" -t auto "$DEV_PATH" "$TARGET" >> "$LOG_FILE" 2>&1; then
  log "Mounted $DEV_PATH at $TARGET (mode=$MODE, fstype=${FSTYPE:-auto}, opts=$MOUNT_OPTS)"
  exit 0
fi

log "Mount failed for $DEV_PATH at $TARGET (mode=$MODE, fstype=${FSTYPE:-auto})"
exit 0
