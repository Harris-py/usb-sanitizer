"""
Hardware Layer — OLED Display, WS2812B RGB Bar, Physical Buttons
All hardware calls are non-blocking and fail silently if hardware isn't present.
"""

import threading
import time
from datetime import datetime

import config


# ─────────────────────────────────────────────────────────────────────────────
#  OLED Display (SSD1306, 128×64, I2C)
#  Install: pip install luma.oled pillow --break-system-packages
# ─────────────────────────────────────────────────────────────────────────────

class OLEDDisplay:
    """
    Controls the SSD1306 OLED.
    Shows: status, progress bar, file count, threat count, QR code.
    """

    def __init__(self):
        self._device = None
        self._lock = threading.Lock()
        self._init_display()

    def _init_display(self):
        try:
            from luma.core.interface.serial import i2c
            from luma.oled.device import ssd1306
            serial = i2c(port=1, address=config.OLED_I2C_ADDRESS)
            self._device = ssd1306(serial,
                                   width=config.OLED_WIDTH,
                                   height=config.OLED_HEIGHT)
            self.show_idle()
            print("[OLED] Display initialised")
        except Exception as e:
            print(f"[OLED] Not available: {e}")

    def show_idle(self):
        self._draw(lambda draw, W, H: [
            draw.rectangle((0, 0, W-1, H-1), outline=255),
            draw.text((4, 4),  "USB Sanitizer",  fill=255),
            draw.text((4, 18), "v1.0",            fill=255),
            draw.text((4, 36), "Insert USB to",   fill=255),
            draw.text((4, 48), "begin...",         fill=255),
        ])

    def show_progress(self, percent: int, current: int, total: int,
                      threats: int, filename: str = "", title: str = "Scanning..."):
        """Progress bar + counters."""
        bar_w = int((config.OLED_WIDTH - 8) * percent / 100)

        def render(draw, W, H):
            draw.text((0, 0),  title[:20],      fill=255)
            draw.text((0, 12), f"{percent}%  {current}/{total} files",  fill=255)
            draw.text((0, 24), f"Threats: {threats}", fill=255)
            # Progress bar
            draw.rectangle((4, 36, W-4, 44), outline=255)
            if bar_w > 0:
                draw.rectangle((4, 36, 4 + bar_w, 44), fill=255)
            # Filename (truncated)
            short = filename[-18:] if len(filename) > 18 else filename
            draw.text((0, 50), short, fill=255)

        self._draw(render)

    def show_complete(self, clean: int, threats: int, blocked: int):
        icon = "✓ CLEAN" if threats == 0 else "! THREATS"

        def render(draw, W, H):
            draw.text((0, 0),  icon,                      fill=255)
            draw.line((0, 12, W, 12),                     fill=255)
            draw.text((0, 16), f"Clean:   {clean}",       fill=255)
            draw.text((0, 28), f"Threats: {threats}",     fill=255)
            draw.text((0, 40), f"Blocked: {blocked}",     fill=255)
            draw.text((0, 52), "WiFi: USBSanitizer",      fill=255)

        self._draw(render)

    def show_threat_alert(self, filename: str, threat_name: str):
        def render(draw, W, H):
            draw.rectangle((0, 0, W-1, H-1), outline=255)
            draw.text((4, 4),  "! THREAT FOUND",          fill=255)
            draw.text((4, 18), filename[-18:],             fill=255)
            draw.text((4, 32), threat_name[:20],           fill=255)
            draw.text((4, 48), "Quarantined",              fill=255)

        self._draw(render)

    def show_updating(self):
        self._draw(lambda draw, W, H: [
            draw.text((0, 20), "Updating virus", fill=255),
            draw.text((0, 34), "definitions...", fill=255),
        ])

    def show_status(self, title: str, line1: str = "", line2: str = "", line3: str = ""):
        """Generic status screen."""
        def render(draw, W, H):
            draw.rectangle((0, 0, W-1, H-1), outline=255)
            draw.text((4, 4), str(title)[:20], fill=255)
            draw.line((0, 16, W, 16), fill=255)
            draw.text((4, 22), str(line1)[:20], fill=255)
            draw.text((4, 34), str(line2)[:20], fill=255)
            draw.text((4, 46), str(line3)[:20], fill=255)

        self._draw(render)


    def show_qr(self, url: str = "http://192.168.4.1"):
        """Render a QR code pointing to the web dashboard."""
        try:
            import qrcode
            qr = qrcode.QRCode(box_size=2, border=1)
            qr.add_data(url)
            qr.make(fit=True)
            img = qr.make_image(fill_color="white", back_color="black")
            # Resize to fit OLED
            img = img.resize((config.OLED_HEIGHT, config.OLED_HEIGHT))
            self._draw_image(img)
        except ImportError:
            self._draw(lambda draw, W, H: [
                draw.text((0, 20), "192.168.4.1",   fill=255),
                draw.text((0, 36), "Connect WiFi:", fill=255),
                draw.text((0, 48), "USBSanitizer",  fill=255),
            ])

    # ── Internal ──────────────────────────────────────────────────────────

    def _draw(self, render_fn):
        """Thread-safe draw with luma.oled's canvas."""
        if not self._device:
            return
        try:
            from luma.core.render import canvas
            with self._lock:
                with canvas(self._device) as draw:
                    W = config.OLED_WIDTH
                    H = config.OLED_HEIGHT
                    render_fn(draw, W, H)
        except Exception as e:
            print(f"[OLED] Draw error: {e}")

    def _draw_image(self, img):
        if not self._device:
            return
        try:
            with self._lock:
                self._device.display(img.convert("1"))
        except Exception as e:
            print(f"[OLED] Image draw error: {e}")


# ─────────────────────────────────────────────────────────────────────────────
#  WS2812B NeoPixel RGB LED Bar
#  Install: pip install rpi_ws281x adafruit-circuitpython-neopixel --break-system-packages
#  Note: must run as root for PWM GPIO access
# ─────────────────────────────────────────────────────────────────────────────

# Colour presets (R, G, B)
C_OFF    = (0,   0,   0)
C_WHITE  = (30,  30,  30)   # Dim white — idle
C_BLUE   = (0,   0,  60)    # Scanning
C_GREEN  = (0,  60,   0)    # Clean
C_RED    = (60,  0,   0)    # Threat
C_AMBER  = (60, 30,   0)    # Warning


class RGBBar:
    """
    Controls a strip of WS2812B NeoPixel LEDs as a progress/status bar.
    """

    def __init__(self):
        self._pixels = None
        self._lock = threading.Lock()
        self._blink_thread = None
        self._blinking = False
        self._init_strip()

    def _init_strip(self):
        try:
            import board
            import neopixel
            pin = getattr(board, f"D{config.GPIO_NEOPIXEL_PIN}")
            self._pixels = neopixel.NeoPixel(
                pin, config.NEOPIXEL_COUNT,
                brightness=0.3, auto_write=False
            )
            self.idle()
            print("[RGB] NeoPixel bar initialised")
        except Exception as e:
            print(f"[RGB] Not available: {e}")

    def idle(self):
        """Slow pulsing white — waiting for USB."""
        self._stop_blink()
        self._fill(C_WHITE)

    def set_progress(self, percent: int):
        """Fill N LEDs blue proportional to progress."""
        self._stop_blink()
        if not self._pixels:
            return
        n = int(percent / 100 * config.NEOPIXEL_COUNT)
        with self._lock:
            for i in range(config.NEOPIXEL_COUNT):
                self._pixels[i] = C_BLUE if i < n else C_OFF
            self._pixels.show()

    def all_green(self):
        """All LEDs green — scan complete, all clean."""
        self._stop_blink()
        self._fill(C_GREEN)

    def all_red(self):
        """All LEDs red — threat found."""
        self._stop_blink()
        self._fill(C_RED)

    def flash_threat(self, duration: float = 3.0):
        """Flash red rapidly for `duration` seconds."""
        self._stop_blink()
        self._blinking = True

        def _blink():
            end = time.time() + duration
            while self._blinking and time.time() < end:
                self._fill(C_RED)
                time.sleep(0.15)
                self._fill(C_OFF)
                time.sleep(0.15)
            if not self._blinking:
                return
            self.all_red()

        self._blink_thread = threading.Thread(target=_blink, daemon=True)
        self._blink_thread.start()

    def warning(self):
        """Amber — threats found but scan continued."""
        self._stop_blink()
        self._fill(C_AMBER)

    def off(self):
        self._stop_blink()
        self._fill(C_OFF)

    # ── Internal ──────────────────────────────────────────────────────────

    def _fill(self, colour):
        if not self._pixels:
            return
        with self._lock:
            self._pixels.fill(colour)
            self._pixels.show()

    def _stop_blink(self):
        self._blinking = False
        if self._blink_thread and self._blink_thread.is_alive():
            self._blink_thread.join(timeout=1.0)


# ─────────────────────────────────────────────────────────────────────────────
#  Physical Buttons (GPIO input with debounce)
# ─────────────────────────────────────────────────────────────────────────────

class ButtonHandler:
    """
    Handles the three physical buttons with software debounce.
    Accepts callbacks for short and long press per button.
    """

    def __init__(self):
        self._gpio = None
        self._callbacks = {}   # pin → {short: fn, long: fn}
        self._press_times = {}
        self._init_gpio()

    def _init_gpio(self):
        try:
            import RPi.GPIO as GPIO
            self._gpio = GPIO
            GPIO.setmode(GPIO.BCM)
            for pin in (config.GPIO_BTN_START,
                        config.GPIO_BTN_CANCEL,
                        config.GPIO_BTN_REPORT):
                GPIO.setup(pin, GPIO.IN, pull_up_down=GPIO.PUD_UP)
                GPIO.add_event_detect(
                    pin, GPIO.BOTH,
                    callback=self._handle_event,
                    bouncetime=config.BUTTON_DEBOUNCE
                )
            print("[BTN] GPIO buttons initialised")
        except Exception as e:
            print(f"[BTN] GPIO not available: {e}")

    def on_start(self, short=None, long=None):
        self._set_callbacks(config.GPIO_BTN_START, short, long)

    def on_cancel(self, short=None, long=None):
        self._set_callbacks(config.GPIO_BTN_CANCEL, short, long)

    def on_report(self, short=None, long=None):
        self._set_callbacks(config.GPIO_BTN_REPORT, short, long)

    def cleanup(self):
        if self._gpio:
            try:
                self._gpio.cleanup()
            except Exception:
                pass

    # ── Internal ──────────────────────────────────────────────────────────

    def _set_callbacks(self, pin, short, long):
        self._callbacks[pin] = {"short": short, "long": long}

    def _handle_event(self, pin):
        if not self._gpio:
            return
        if self._gpio.input(pin) == self._gpio.LOW:  # Button pressed
            self._press_times[pin] = time.time()
        else:  # Button released
            if pin not in self._press_times:
                return
            duration = time.time() - self._press_times.pop(pin)
            cbs = self._callbacks.get(pin, {})
            if duration >= 1.0 and cbs.get("long"):
                threading.Thread(target=cbs["long"], daemon=True).start()
            elif duration < 1.0 and cbs.get("short"):
                threading.Thread(target=cbs["short"], daemon=True).start()


# ─────────────────────────────────────────────────────────────────────────────
#  Hardware Controller — ties OLED + RGB + Buttons to pipeline events
# ─────────────────────────────────────────────────────────────────────────────

class HardwareController:
    """
    Single entry point for hardware.
    Register as a pipeline subscriber — receives events and drives hardware.
    """

    def __init__(self, pipeline):
        self.oled    = OLEDDisplay()
        self.rgb     = RGBBar()
        self.buttons = ButtonHandler()
        self._pipeline = pipeline
        self._threats = 0
        self._setup_buttons()

    def _setup_buttons(self):
        self.buttons.on_start(
            short=self._btn_start,
            long=self._btn_force_rescan,
        )
        self.buttons.on_cancel(
            short=self._pipeline.cancel,
        )
        self.buttons.on_report(
            short=self._btn_cycle_display,
            long=self._btn_show_qr,
        )

    def handle_event(self, event: dict):
        """Pipeline subscriber callback."""
        ev = event.get("event")

        if ev == "progress":
            pct     = event.get("percent", 0)
            current = event.get("current", 0)
            total   = event.get("total", 0)
            fname   = event.get("file", "")
            phase   = event.get("state", "scanning")
            title   = "Sanitizing..." if phase == "sanitizing" else "Scanning..."
            self.rgb.set_progress(pct)
            self.oled.show_progress(pct, current, total, self._threats, fname, title=title)

        elif ev == "status":
            state = event.get("state")
            message = event.get("message", "")

            if state == "source_ready":
                self.rgb.warning()
                self.oled.show_status(
                    "SOURCE READY",
                    message[:20],
                    "Choose action",
                    "Dashboard"
                )

            elif state == "usb_connected":
                self.rgb.idle()
                self.oled.show_status(
                    "USB CONNECTED",
                    "Detected device",
                    "Select source",
                    "from dashboard"
                )

            elif state == "source_mounted":
                self.rgb.warning()
                self.oled.show_status(
                    "SOURCE MOUNTED",
                    message[:20],
                    "Select destination",
                    ""
                )

            elif state == "destination_mounted":
                self.rgb.warning()
                self.oled.show_status(
                    "DESTINATION",
                    "mounted",
                    "Select source",
                    ""
                )

            elif state == "ready_for_prescan":
                self.rgb.idle()
                self.oled.show_status(
                    "READY",
                    "for pre-scan",
                    "Use dashboard",
                    "to start"
                )

            elif state == "ready":
                self.rgb.idle()
                self.oled.show_status(
                    "USBs READY",
                    message[:20],
                    "Ready to scan",
                    ""
                )

            elif state == "prescanning":
                self.rgb.set_progress(0)
                self.oled.show_status(
                    "PRE-SCANNING",
                    message[:20],
                    "Please wait",
                    ""
                )

            elif state == "prescan_done":
                s = event.get("summary", {})
                self.rgb.warning() if s.get("threats", 0) or s.get("blocked", 0) else self.rgb.all_green()
                self.oled.show_status(
                    "PRESCAN DONE",
                    f"Threats: {s.get('threats', 0)}",
                    f"Blocked: {s.get('blocked', 0)}",
                    "Proceed?"
                )

            elif state == "waiting_confirm":
                s = event.get("summary", {})
                threats = s.get("threats", s.get("threatened_files", 0))
                blocked = s.get("blocked", s.get("blocked_files", 0))
                self.rgb.warning() if threats or blocked else self.rgb.all_green()
                self.oled.show_status(
                    "PRESCAN DONE",
                    f"Threats: {threats}",
                    f"Blocked: {blocked}",
                    "Proceed?"
                )

            elif state == "sanitizing":
                self.rgb.set_progress(0)
                self.oled.show_status(
                    "SANITIZING",
                    message[:20],
                    "Please wait",
                    ""
                )

            elif state == "ai_generating":
                self.rgb.warning()
                self.oled.show_status(
                    "AI REPORT",
                    "Generating...",
                    "",
                    ""
                )

            elif state == "ai_done":
                self.rgb.idle()
                self.oled.show_status(
                    "AI REPORT READY",
                    "Check dashboard",
                    "",
                    ""
                )

            elif state == "demo_mode":
                self.rgb.warning()
                self.oled.show_status(
                    "DEMO MODE",
                    "Demo data loaded",
                    "No real USB data",
                    ""
                )

            elif state == "session_reset":
                self.rgb.idle()
                self.oled.show_status(
                    "SESSION RESET",
                    "Ready for",
                    "new scan",
                    ""
                )

            elif state == "report_exported":
                self.rgb.idle()
                self.oled.show_status(
                    "REPORT EXPORTED",
                    "Saved/downloaded",
                    "",
                    ""
                )

            elif state == "error":
                self.rgb.all_red()
                self.oled.show_status(
                    "ERROR",
                    message[:20],
                    "Check dashboard",
                    ""
                )

            elif state == "updating":
                self.oled.show_updating()

            elif state == "idle":
                self.rgb.idle()
                self.oled.show_idle()

            elif state == "clean":
                s = event.get("summary", {})
                clean_count = s.get("clean_files", s.get("copied", 0) + s.get("cdr_cleaned", 0))
                threat_count = s.get(
                    "threatened_files",
                    s.get("skipped_threats", 0) + s.get("skipped_suspicious", 0) + s.get("failed", 0),
                )
                blocked_count = s.get("blocked_files", s.get("skipped_blocked", 0))
                self.rgb.all_green()
                self.oled.show_complete(
                    clean_count,
                    threat_count,
                    blocked_count,
                )

            elif state == "threats_found":
                s = event.get("summary", {})
                clean_count = s.get("clean_files", s.get("copied", 0) + s.get("cdr_cleaned", 0))
                threat_count = s.get(
                    "threatened_files",
                    s.get("skipped_threats", 0) + s.get("skipped_suspicious", 0) + s.get("failed", 0),
                )
                blocked_count = s.get("blocked_files", s.get("skipped_blocked", 0))
                self.rgb.warning()
                self.oled.show_complete(
                    clean_count,
                    threat_count,
                    blocked_count,
                )

        elif ev == "threat":
            self._threats += 1
            self.rgb.flash_threat(duration=2.0)
            self.oled.show_threat_alert(
                event.get("file", ""),
                event.get("threat", ""),
            )
            time.sleep(2.5)  # Show alert briefly

    # ── Button callbacks ──────────────────────────────────────────────────

    def _btn_start(self):
        import threading
        from main import ScanPipeline
        print("[BTN] Start pressed")
        t = threading.Thread(target=self._pipeline.run, daemon=True)
        t.start()

    def _btn_force_rescan(self):
        print("[BTN] Force rescan (long press)")
        self._btn_start()

    def _btn_cycle_display(self):
        print("[BTN] Cycle display (report view)")
        # Could cycle through summary / log stats on OLED

    def _btn_show_qr(self):
        print("[BTN] Show QR code")
        self.oled.show_qr(f"http://{config.HOTSPOT_IP}")
