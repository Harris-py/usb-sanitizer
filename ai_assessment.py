#!/usr/bin/env python3

import json
import os
from urllib import error, request

import config


GROQ_CHAT_URL = "https://api.groq.com/openai/v1/chat/completions"
BROWSER_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux armv7l; Raspberry Pi) "
    "AppleWebKit/537.36 Chrome/120 Safari/537.36"
)
ENV_FILE_CANDIDATES = (
    "/etc/usb-sanitizer.env",
    "/home/haris/usb_sanitizer/.env",
)


def _limit_items(items, n=20):
    return (items or [])[:n]


def _pick_fields(items, fields):
    rows = []
    for item in _limit_items(items):
        row = {}
        for f in fields:
            if f in item:
                row[f] = item[f]
        rows.append(row)
    return rows


def _build_metadata_payload(prescan_report: dict, sanitize_report: dict) -> dict:
    prescan_summary = (prescan_report or {}).get("summary", {})
    sanitize_summary = (sanitize_report or {}).get("summary", {})

    return {
        "prescan_summary": prescan_summary,
        "sanitize_summary": sanitize_summary,
        "prescan_threats": _pick_fields(
            (prescan_report or {}).get("threats", []),
            ("file", "layer", "reason", "status"),
        ),
        "prescan_suspicious": _pick_fields(
            (prescan_report or {}).get("suspicious", []),
            ("file", "layer", "reason", "status"),
        ),
        "prescan_blocked": _pick_fields(
            (prescan_report or {}).get("blocked", []),
            ("file", "layer", "reason", "status"),
        ),
        "sanitize_copied": _pick_fields(
            (sanitize_report or {}).get("copied", []),
            ("file", "action"),
        ),
        "sanitize_cdr_cleaned": _pick_fields(
            (sanitize_report or {}).get("cdr_cleaned", []),
            ("file", "action"),
        ),
        "sanitize_skipped": _pick_fields(
            (sanitize_report or {}).get("skipped", []),
            ("file", "category", "reason"),
        ),
        "sanitize_failed": _pick_fields(
            (sanitize_report or {}).get("failed", []),
            ("file", "reason"),
        ),
    }


def _strip_wrapping_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def _load_groq_key_from_env_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("export "):
                    line = line[len("export "):].strip()
                if "=" not in line:
                    continue
                key, value = line.split("=", 1)
                if key.strip() != "GROQ_API_KEY":
                    continue
                return _strip_wrapping_quotes(value.strip())
    except OSError:
        return ""
    return ""


def resolve_groq_api_key() -> str:
    env_key = os.environ.get("GROQ_API_KEY", "").strip()
    if env_key:
        return env_key

    for path in ENV_FILE_CANDIDATES:
        file_key = _load_groq_key_from_env_file(path).strip()
        if file_key:
            return file_key
    return ""


def is_groq_api_key_configured() -> bool:
    return bool(resolve_groq_api_key())


def generate_ai_assessment(prescan_report: dict, sanitize_report: dict) -> str:
    api_key = resolve_groq_api_key()
    if not api_key:
        return "AI assessment unavailable: GROQ_API_KEY is not configured."

    metadata = _build_metadata_payload(prescan_report, sanitize_report)

    system_prompt = (
        "You are a defensive cybersecurity assistant for a Raspberry Pi USB sanitizer. "
        "Explain scan results to a normal user. Do not exaggerate. "
        "Do not claim certainty beyond the report."
    )

    user_prompt = (
        "Use only the metadata below. Do not assume missing facts.\n\n"
        "Provide this structure:\n"
        "1) Risk level: Low/Medium/High\n"
        "2) What was found\n"
        "3) What was blocked\n"
        "4) What was skipped\n"
        "5) What was copied or cleaned\n"
        "6) Recommended action\n"
        "7) Short plain-English summary\n\n"
        "Metadata JSON:\n"
        f"{json.dumps(metadata, indent=2)}"
    )

    payload = {
        "model": config.GROQ_MODEL,
        "temperature": 0.2,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }

    body = json.dumps(payload).encode("utf-8")
    req = request.Request(
        GROQ_CHAT_URL,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": BROWSER_USER_AGENT,
            "Accept": "application/json",
            "Accept-Language": "en-US,en;q=0.9",
        },
    )

    try:
        with request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")
        print(f"[AI] Groq API HTTP {e.code}: {detail[:1000]}")
        lowered = detail.lower()
        if e.code == 403 and ("1010" in lowered or "error code: 1010" in lowered):
            return (
                "AI assessment unavailable: Groq blocked this client/network with "
                "Cloudflare 1010. Try running from another network or use OpenAI-compatible fallback."
            )
        return f"AI assessment unavailable: Groq API error ({e.code}): {detail[:300]}"
    except Exception as e:
        return f"AI assessment unavailable: request failed ({e})"

    choices = data.get("choices") or []
    if not choices:
        return "AI assessment unavailable: Groq returned no completion."
    content = ((choices[0] or {}).get("message") or {}).get("content", "")
    content = content.strip()
    if not content:
        return "AI assessment unavailable: Groq returned empty content."
    return content
