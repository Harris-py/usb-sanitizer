import threading

_lock = threading.Lock()

state = {
    "status": "idle",
    "message": "Waiting for USB devices...",
    "usb_devices": [],
    "source": None,
    "destination": None,
    "source_selection_mode": None,      # manual | auto | None
    "destination_selection_mode": None, # manual | manual_none | auto | None
    "prescan_report": None,
    "sanitize_report": None,
    "ai_report": None,
    "scan_running": False,
    "sanitize_running": False,
    "last_error": None,
}


def get_state():
    with _lock:
        return dict(state)


def update_state(**kwargs):
    with _lock:
        state.update(kwargs)
        return dict(state)


def set_usb_devices(devices):
    return update_state(usb_devices=devices)


def select_usb(source=None, destination=None, source_mode=None, destination_mode=None):
    updates = {
        "source": source,
        "destination": destination,
    }

    if source_mode is not None:
        updates["source_selection_mode"] = source_mode
    elif source is None:
        updates["source_selection_mode"] = None

    if destination_mode is not None:
        updates["destination_selection_mode"] = destination_mode
    elif destination is None:
        updates["destination_selection_mode"] = None

    return update_state(**updates)
