#!/usr/bin/env python3

import json
import subprocess

import config


SYSTEM_MOUNTPOINTS = {
    "/",
    "/boot",
    "/boot/firmware",
    "/home",
    "/var",
    "/tmp",
}


def _is_system_mountpoint(mountpoint: str) -> bool:
    if not mountpoint:
        return False
    if mountpoint == "/":
        return True
    for base in SYSTEM_MOUNTPOINTS - {"/"}:
        if mountpoint == base or mountpoint.startswith(base + "/"):
            return True
    return False


def _run(cmd):
    return subprocess.check_output(cmd, text=True).strip()


def list_usb_devices():
    try:
        raw = _run([
            "lsblk",
            "-J",
            "-o",
            "NAME,PATH,SIZE,FSTYPE,LABEL,MOUNTPOINT,MODEL,TRAN,TYPE"
        ])
        data = json.loads(raw)
    except Exception:
        return []

    devices = []

    def walk(node, parent_model="", parent_tran=""):
        model = node.get("model") or parent_model
        tran = node.get("tran") or parent_tran

        if node.get("type") == "part":
            path = node.get("path") or ""
            mountpoint = node.get("mountpoint") or ""
            label = node.get("label") or node.get("name") or "USB"
            fstype = node.get("fstype") or ""
            size = node.get("size") or ""
            name = node.get("name") or ""
            is_usb = (tran or "").lower() == "usb"

            if not mountpoint:
                return

            # Never show Raspberry Pi OS/system partitions as sanitizer targets.
            if _is_system_mountpoint(mountpoint):
                return

            # Accept normal desktop automounts and sanitizer auto-mount paths.
            is_candidate = (
                mountpoint.startswith("/media/haris/")
                or mountpoint in {config.SOURCE_AUTO_MOUNT, config.DEST_AUTO_MOUNT}
            )

            if is_candidate and is_usb:
                role_hint = None
                if mountpoint == config.SOURCE_AUTO_MOUNT:
                    role_hint = "auto_source"
                elif mountpoint == config.DEST_AUTO_MOUNT:
                    role_hint = "auto_destination"

                devices.append({
                    "id": path,
                    "name": name,
                    "path": path,
                    "mountpoint": mountpoint,
                    "label": label,
                    "fstype": fstype,
                    "size": size,
                    "model": model or "USB Storage",
                    "role_hint": role_hint,
                })

        for child in node.get("children", []) or []:
            walk(child, model, tran)

    for dev in data.get("blockdevices", []):
        walk(dev)

    return devices


def get_device_by_id(device_id):
    for d in list_usb_devices():
        if d["id"] == device_id or d["path"] == device_id:
            return d
    return None


if __name__ == "__main__":
    print(json.dumps(list_usb_devices(), indent=2))
