#!/usr/bin/env python3
"""
USB Sanitizer — Dashboard Entry Point

This starts:
- OLED / RGB hardware layer
- Web dashboard
- USB selection API

It does NOT automatically run the scan.
The dashboard will choose source/destination USB first.
"""

import time

import config
from main import ScanPipeline
from hardware.controller import HardwareController
from web.server import start_server, set_event_dispatcher, refresh_usb_state


def run():
    print("=" * 50)
    print("  USB Sanitizer — Starting Dashboard")
    print("=" * 50)

    # Create pipeline object so hardware/web can subscribe to future events.
    # Do NOT call pipeline.run() here.
    pipeline = ScanPipeline()

    # Start hardware layer
    hw = HardwareController(pipeline)
    pipeline.subscribe(hw.handle_event)

    # Start web server
    web_handler = start_server()
    pipeline.subscribe(web_handler)

    # Allow dashboard actions, like USB selection, to update OLED/RGB too.
    set_event_dispatcher(hw.handle_event)

    print(f"[WEB] Dashboard at http://{config.HOTSPOT_IP}")
    print("[SYS] Ready. Choose source/destination USB from dashboard.")
    print("[SYS] Waiting for dashboard command...")

    try:
        while True:
            try:
                refresh_usb_state(trigger_events=True)
            except Exception as e:
                print(f"[SYS] USB refresh failed: {e}")
            time.sleep(2)

    except KeyboardInterrupt:
        print("\n[SYS] Shutting down...")
        try:
            hw.buttons.cleanup()
        except Exception:
            pass

        try:
            hw.rgb.off()
        except Exception:
            pass


if __name__ == "__main__":
    run()
