#!/usr/bin/env python3
"""Zero-dependency reference OpsIoT REST API v1 Gateway Server.

Implements the complete `/api/v1/iot/**` specification documented in `docs/IOT_API.md`:
- Auth verification (`hmac`, `bearer`, `apikey`, or `none`)
- Device registry, telemetry ingestion + pending-command queue for ESP32/edge nodes
- Device command control, scenes, and threshold alerts

Run directly:
    python examples/iot_gateway_server.py --host 127.0.0.1 --port 18180 --auth hmac --token your_secret_token_at_least_24_chars
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class InMemoryIoTGateway:
    """Thread-safe in-memory IoT state store with sample devices, scenes & alerts."""

    def __init__(self, auth_mode: str = "hmac", token: str = ""):
        self.auth_mode = auth_mode.lower()
        self.token = token
        self._lock = threading.Lock()
        self._nonces: dict[str, float] = {}
        self.devices: dict[str, dict[str, Any]] = {
            "esp32-desk-01": {
                "id": "esp32-desk-01",
                "name": "书桌温湿度与台灯",
                "type": "light",
                "room": "bedroom",
                "online": True,
                "dangerous": False,
                "lastSeen": utc_now_iso(),
                "state": {"power": "on", "brightness": 80},
                "telemetry": {
                    "temperature": {"value": 24.5, "unit": "°C"},
                    "humidity": {"value": 48, "unit": "%"},
                    "rssi": {"value": -58, "unit": "dBm"},
                },
                "capabilities": ["turn_on", "turn_off", "toggle", "set_brightness"],
            },
            "rack-sensor-01": {
                "id": "rack-sensor-01",
                "name": "机柜环境监测",
                "type": "sensor",
                "room": "server_rack",
                "online": True,
                "dangerous": False,
                "lastSeen": utc_now_iso(),
                "state": {"status": "normal"},
                "telemetry": {
                    "temperature": {"value": 31.2, "unit": "°C"},
                    "power": {"value": 42.8, "unit": "W"},
                },
                "capabilities": [],
            },
            "main-breaker-01": {
                "id": "main-breaker-01",
                "name": "实验台总电源继电器",
                "type": "switch",
                "room": "lab",
                "online": True,
                "dangerous": True,
                "lastSeen": utc_now_iso(),
                "state": {"power": "on"},
                "telemetry": {"power": {"value": 65.0, "unit": "W"}},
                "capabilities": ["turn_on", "turn_off", "power_cut"],
            },
        }
        self.pending_commands: dict[str, list[dict[str, Any]]] = {}
        self.scenes: dict[str, dict[str, Any]] = {
            "work_desk": {
                "id": "work_desk",
                "name": "专注工作模式",
                "description": "打开书桌台灯并将亮度设为 90%",
                "actions": [("esp32-desk-01", "turn_on", {"brightness": 90})],
            },
            "sleep_mode": {
                "id": "sleep_mode",
                "name": "睡眠模式",
                "description": "关闭书桌台灯",
                "actions": [("esp32-desk-01", "turn_off", {})],
            },
        }
        self.alerts: list[dict[str, Any]] = []

    def verify_auth(self, method: str, path: str, raw_query: str, headers: Any) -> tuple[bool, str]:
        if self.auth_mode == "none":
            return True, ""
        if not self.token:
            return False, "Gateway token is not configured"
        if self.auth_mode == "bearer":
            got = str(headers.get("Authorization") or "")
            if hmac.compare_digest(got, f"Bearer {self.token}"):
                return True, ""
            return False, "Invalid Bearer token"
        if self.auth_mode == "apikey":
            got = str(headers.get("X-API-Key") or "")
            if hmac.compare_digest(got, self.token):
                return True, ""
            return False, "Invalid API key"
        if self.auth_mode == "hmac":
            ts_raw = headers.get("X-Bot-Timestamp")
            nonce = str(headers.get("X-Bot-Nonce") or "").strip()
            sig = str(headers.get("X-Bot-Signature") or "").strip().lower()
            if not ts_raw or not nonce or not sig:
                return False, "Missing HMAC headers"
            try:
                ts = int(ts_raw)
            except ValueError:
                return False, "Invalid timestamp"
            now = time.time()
            if abs(now - ts) > 90:
                return False, "Timestamp expired"
            with self._lock:
                self._nonces = {k: v for k, v in self._nonces.items() if now - v <= 90}
                if nonce in self._nonces:
                    return False, "Replay nonce detected"
                canonical = f"{ts}\n{nonce}\n{method.upper()}\n{path}\n{raw_query}"
                expected = hmac.new(self.token.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
                if not hmac.compare_digest(expected, sig):
                    return False, "Invalid HMAC signature"
                self._nonces[nonce] = now
            return True, ""
        return False, f"Unsupported auth mode: {self.auth_mode}"

    def execute_command(self, device_id: str, action: str, params: dict[str, Any]) -> dict[str, Any] | None:
        with self._lock:
            dev = self.devices.get(device_id)
            if not dev:
                return None
            state = dev.setdefault("state", {})
            act = action.lower()
            if act in ("turn_on", "on"):
                state["power"] = "on"
            elif act in ("turn_off", "off", "power_cut"):
                state["power"] = "off"
            elif act == "toggle":
                state["power"] = "off" if state.get("power") == "on" else "on"
            if "brightness" in params:
                state["brightness"] = max(0, min(100, int(params["brightness"])))
            for k, v in params.items():
                if k != "brightness":
                    state[k] = v
            dev["lastSeen"] = utc_now_iso()
            self.pending_commands.setdefault(device_id, []).append({"action": action, "params": params})
            return {
                "ok": True,
                "deviceId": device_id,
                "action": action,
                "state": dict(state),
                "message": f"状态已更新：{state}",
            }

    def ingest_telemetry(self, device_id: str, body: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            dev = self.devices.get(device_id)
            if dev is None:
                dev = {
                    "id": device_id,
                    "name": body.get("name") or device_id,
                    "type": body.get("type") or "sensor",
                    "room": body.get("room") or "",
                    "online": True,
                    "dangerous": bool(body.get("dangerous", False)),
                    "lastSeen": utc_now_iso(),
                    "state": {},
                    "telemetry": {},
                    "capabilities": list(body.get("capabilities") or []),
                }
                self.devices[device_id] = dev
            if body.get("name"):
                dev["name"] = body["name"]
            if body.get("room"):
                dev["room"] = body["room"]
            if isinstance(body.get("state"), dict):
                dev["state"].update(body["state"])
            if isinstance(body.get("telemetry"), dict):
                dev["telemetry"].update(body["telemetry"])
                temp_obj = dev["telemetry"].get("temperature")
                temp_val = temp_obj.get("value") if isinstance(temp_obj, dict) else temp_obj
                if isinstance(temp_val, (int, float)) and temp_val >= 40.0:
                    self.alerts.insert(
                        0,
                        {
                            "severity": "warning",
                            "deviceId": device_id,
                            "deviceName": dev["name"],
                            "message": f"温度过高：{temp_val}°C（超过阈值 40°C）",
                            "timestamp": utc_now_iso(),
                            "acknowledged": False,
                        },
                    )
                    self.alerts = self.alerts[:50]
            dev["online"] = True
            dev["lastSeen"] = utc_now_iso()
            queued = self.pending_commands.pop(device_id, [])
            return {"ok": True, "deviceId": device_id, "pendingCommands": queued}


def make_handler(gateway: InMemoryIoTGateway):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: Any) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return {}
            data = self.rfile.read(min(length, 1024 * 1024))
            try:
                parsed = json.loads(data.decode("utf-8"))
                return parsed if isinstance(parsed, dict) else {}
            except json.JSONDecodeError:
                return {}

        def _dispatch(self, method: str) -> None:
            parts = urlsplit(self.path)
            path = parts.path
            raw_query = parts.query
            ok, err = gateway.verify_auth(method, path, raw_query, self.headers)
            if not ok:
                self._send_json(401, {"code": 401, "message": err})
                return

            if method == "GET" and path == "/api/v1/iot/health":
                devs = list(gateway.devices.values())
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "version": "1.0.0",
                        "totalDevices": len(devs),
                        "onlineDevices": sum(1 for d in devs if d.get("online")),
                        "timestamp": utc_now_iso(),
                    },
                )
                return

            if method == "GET" and path == "/api/v1/iot/devices":
                qs = parse_qs(raw_query)
                room = (qs.get("room") or [""])[0].lower()
                dtype = (qs.get("type") or [""])[0].lower()
                online = (qs.get("online") or [""])[0].lower() == "true"
                out = []
                for d in gateway.devices.values():
                    if room and room not in str(d.get("room", "")).lower():
                        continue
                    if dtype and dtype != str(d.get("type", "")).lower():
                        continue
                    if online and not d.get("online"):
                        continue
                    out.append(d)
                self._send_json(200, {"devices": out})
                return

            if method == "GET" and path == "/api/v1/iot/scenes":
                scenes = [
                    {"id": s["id"], "name": s["name"], "description": s["description"]}
                    for s in gateway.scenes.values()
                ]
                self._send_json(200, {"scenes": scenes})
                return

            if method == "GET" and path == "/api/v1/iot/alerts":
                qs = parse_qs(raw_query)
                limit = int((qs.get("limit") or ["20"])[0])
                self._send_json(200, {"alerts": gateway.alerts[: max(1, min(50, limit))]})
                return

            if path.startswith("/api/v1/iot/devices/"):
                rest = path[len("/api/v1/iot/devices/") :].split("/")
                device_id = unquote(rest[0])
                if method == "GET" and len(rest) == 1:
                    dev = gateway.devices.get(device_id)
                    if not dev:
                        self._send_json(404, {"code": 404, "message": "Device not found"})
                        return
                    self._send_json(200, dev)
                    return
                if method == "POST" and len(rest) == 2 and rest[1] == "command":
                    body = self._read_json()
                    action = str(body.get("action") or "").strip()
                    if not action:
                        self._send_json(400, {"code": 400, "message": "Missing action"})
                        return
                    res = gateway.execute_command(device_id, action, body.get("params") or {})
                    if not res:
                        self._send_json(404, {"code": 404, "message": "Device not found"})
                        return
                    self._send_json(200, res)
                    return
                if method == "POST" and len(rest) == 2 and rest[1] == "telemetry":
                    body = self._read_json()
                    self._send_json(200, gateway.ingest_telemetry(device_id, body))
                    return

            if method == "POST" and path.startswith("/api/v1/iot/scenes/") and path.endswith("/trigger"):
                scene_id = unquote(path[len("/api/v1/iot/scenes/") : -len("/trigger")])
                sc = gateway.scenes.get(scene_id)
                if not sc:
                    self._send_json(404, {"code": 404, "message": "Scene not found"})
                    return
                for dev_id, act, prm in sc.get("actions") or []:
                    gateway.execute_command(dev_id, act, prm)
                self._send_json(200, {"ok": True, "sceneId": scene_id, "message": f"已触发场景：{sc['name']}"})
                return

            self._send_json(404, {"code": 404, "message": "Not found"})

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

    return Handler


def start_gateway_server(host: str, port: int, auth_mode: str = "hmac", token: str = "") -> tuple[ThreadingHTTPServer, InMemoryIoTGateway]:
    gw = InMemoryIoTGateway(auth_mode=auth_mode, token=token)
    srv = ThreadingHTTPServer((host, port), make_handler(gw))
    return srv, gw


def main() -> None:
    parser = argparse.ArgumentParser(description="Reference OpsIoT REST API v1 Gateway Server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18180)
    parser.add_argument("--auth", choices=["hmac", "bearer", "apikey", "none"], default="hmac")
    parser.add_argument("--token", default="")
    args = parser.parse_args()
    srv, _ = start_gateway_server(args.host, args.port, auth_mode=args.auth, token=args.token)
    print(f"[OpsIoT Gateway] Listening on http://{args.host}:{args.port} (auth={args.auth})")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
