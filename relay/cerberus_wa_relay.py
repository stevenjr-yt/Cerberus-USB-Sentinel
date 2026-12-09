#!/usr/bin/env python3
"""
Cerberus - USB Sentinel v3.0 WhatsApp Photo & Alert Relay
Forwards authenticated endpoint alerts (with optional JPEG intruder webcam capture)
to a local Baileys WhatsApp bot dispatch endpoint (http://127.0.0.1:3999/send)
with a 30-second thread-safe deduplication cache.
"""

import base64
import hashlib
import json
import os
import threading
import time
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LISTEN_HOST = os.environ.get("CERBERUS_RELAY_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("CERBERUS_RELAY_PORT", "3998"))
SECRET = os.environ.get("CERBERUS_RELAY_KEY", "CHANGE_ME_RELAY_KEY")
DEFAULT_TARGET = os.environ.get("CERBERUS_DEFAULT_TARGET", "")
BOT_DISPATCH_URL = os.environ.get("CERBERUS_BOT_URL", "http://127.0.0.1:3999/send")
DEDUP_TTL = 30.0
MAX_IMAGE_BYTES = 8 * 1024 * 1024

_dedup_lock = threading.Lock()
_recent_keys = {}


def is_duplicate(key: str) -> bool:
    now = time.time()
    with _dedup_lock:
        expired = [k for k, ts in _recent_keys.items() if now - ts > DEDUP_TTL]
        for k in expired:
            del _recent_keys[k]
        if key in _recent_keys:
            return True
        _recent_keys[key] = now
        return False


def clear_dedup_key(key: str) -> None:
    with _dedup_lock:
        _recent_keys.pop(key, None)


class CerberusRelayHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def _send_json(self, code: int, obj: dict):
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/health":
            self._send_json(200, {"ok": True, "service": "cerberus-wa-relay", "version": "3.0"})
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        if self.path != "/wa-alert" or self.headers.get("X-EDR-Key") != SECRET:
            self._send_json(403, {"error": "forbidden"})
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        if length <= 0 or length > 14 * 1024 * 1024:
            self._send_json(400, {"error": "invalid content length"})
            return
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception as e:
            self._send_json(400, {"error": f"bad json: {e}"})
            return

        target = (data.get("target") or DEFAULT_TARGET).strip()
        caption = (data.get("message") or "").strip()
        alert_id = (data.get("alert_id") or "").strip()
        image_b64 = (data.get("image_base64") or "").strip()

        clean = "".join(ch for ch in target if ch.isdigit())
        if clean and ("@" not in target) and len(clean) >= 10:
            if clean.startswith("0"):
                clean = "62" + clean[1:]
            target = clean + "@s.whatsapp.net"

        if not target or (not caption and not image_b64):
            self._send_json(400, {"error": "missing target or payload"})
            return

        if alert_id:
            dedup_key = f"id:{target}:{alert_id}"
        else:
            sig = hashlib.sha256(f"{target}|{caption[:240]}".encode("utf-8")).hexdigest()
            dedup_key = f"hash:{sig}"

        if is_duplicate(dedup_key):
            self._send_json(200, {"success": True, "deduplicated": True})
            return

        tmp_img_path = None
        try:
            payload_obj = {"target": target, "caption": caption}
            if image_b64:
                try:
                    raw_img = base64.b64decode(image_b64, validate=False)
                    if 500 <= len(raw_img) <= MAX_IMAGE_BYTES:
                        ext = ".png" if raw_img[:4] == b"\x89PNG" else ".jpg"
                        tmp_img_path = f"/tmp/cerberus_cam_{uuid.uuid4().hex}{ext}"
                        with open(tmp_img_path, "wb") as f:
                            f.write(raw_img)
                        payload_obj["filePath"] = tmp_img_path
                        payload_obj["fileName"] = f"cerberus_capture{ext}"
                except Exception:
                    tmp_img_path = None

            payload = json.dumps(payload_obj).encode("utf-8")
            req = urllib.request.Request(
                BOT_DISPATCH_URL,
                data=payload,
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=25) as r:
                body = r.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        except Exception as e:
            clear_dedup_key(dedup_key)
            self._send_json(502, {"error": str(e)})
        finally:
            if tmp_img_path and os.path.exists(tmp_img_path):
                try:
                    os.remove(tmp_img_path)
                except Exception:
                    pass


if __name__ == "__main__":
    ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), CerberusRelayHandler).serve_forever()
