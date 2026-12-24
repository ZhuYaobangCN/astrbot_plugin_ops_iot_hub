"""Unified IoT Gateway API Client (OpsIoT REST API v1 + Home Assistant Driver).

Supports two pluggable drivers:
1. `standard` (default): Clean `/api/v1/iot/**` REST contract (see `docs/IOT_API.md` and
   `examples/iot_gateway_server.py`) with `hmac`, `bearer`, `apikey`, or `none` auth.
2. `homeassistant`: Direct Home Assistant REST API adapter (`/api/states` & `/api/services`).
"""

from __future__ import annotations

import re
import secrets
import time
from typing import Any
from urllib.parse import quote, urlencode

try:
    from .site_client import sign_request
except ImportError:
    from site_client import sign_request


class IoTApiError(RuntimeError):
    """Raised when an IoT gateway call fails or is rejected."""

    def __init__(self, status: int, message: str):
        super().__init__(f"[{status}] {message}")
        self.status = status
        self.message = message


def _preserve_encoded_url(raw_url: str) -> Any:
    try:
        from yarl import URL
        return URL(raw_url, encoded=True)
    except Exception:
        return raw_url


def _match_score(query: str, item_id: str, name: str, room: str = "") -> int:
    q = (query or "").strip().lower()
    if not q:
        return 0
    iid = (item_id or "").lower()
    nm = (name or "").lower()
    rm = (room or "").lower()
    if q == iid or q == nm:
        return 100
    if nm.startswith(q) or iid.startswith(q):
        return 80
    if q in nm or q in iid:
        return 60
    haystack = f"{iid} {nm} {rm}"
    tokens = [t for t in re.split(r"[\s_\-./]+", q) if t]
    if tokens and all(t in haystack for t in tokens):
        return 45 + min(15, len(tokens) * 3)
    return 0


class IoTClient:
    """Async unified IoT client supporting both Standard OpsIoT REST v1 and Home Assistant."""

    def __init__(
        self,
        base_url: str,
        token: str = "",
        driver: str = "standard",
        auth_mode: str = "hmac",
        timeout_seconds: int = 15,
    ):
        self.base_url = (base_url or "").strip().rstrip("/")
        self.token = (token or "").strip()
        self.driver = (driver or "standard").strip().lower()
        self.auth_mode = (auth_mode or "hmac").strip().lower()
        self.timeout_seconds = max(5, int(timeout_seconds or 15))

    def configured(self) -> bool:
        if not self.base_url:
            return False
        if self.driver == "homeassistant":
            return bool(self.token)
        if self.auth_mode == "none":
            return True
        return bool(self.token)

    def _build_headers(self, method: str, path: str, query: str, actor: str) -> dict[str, str]:
        if not self.configured():
            raise IoTApiError(0, "尚未配置物联网网关（iot_base_url / iot_token）")
        headers: dict[str, str] = {"Accept": "application/json"}
        if self.driver == "homeassistant":
            headers["Authorization"] = f"Bearer {self.token}"
            return headers

        mode = self.auth_mode
        if mode == "hmac":
            ts = int(time.time())
            nonce = secrets.token_hex(12)
            sig = sign_request(self.token, ts, nonce, method, path, query)
            headers.update(
                {
                    "X-Bot-Timestamp": str(ts),
                    "X-Bot-Nonce": nonce,
                    "X-Bot-Signature": sig,
                    "X-Bot-Actor": (actor or "bot")[:80],
                }
            )
        elif mode == "bearer":
            headers["Authorization"] = f"Bearer {self.token}"
            headers["X-Bot-Actor"] = (actor or "bot")[:80]
        elif mode == "apikey":
            headers["X-API-Key"] = self.token
            headers["X-Bot-Actor"] = (actor or "bot")[:80]
        elif mode == "none":
            headers["X-Bot-Actor"] = (actor or "bot")[:80]
        else:
            raise IoTApiError(0, f"不支持的物联网鉴权方式：{mode}")
        return headers

    async def _request(
        self,
        method: str,
        path: str,
        actor: str = "bot",
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        clean_params = [(k, str(v)) for k, v in (params or {}).items() if v is not None and str(v) != ""]
        query = urlencode(clean_params)
        url = f"{self.base_url}{path}" + (f"?{query}" if query else "")
        headers = self._build_headers(method, path, query, actor)
        import aiohttp

        timeout = aiohttp.ClientTimeout(total=self.timeout_seconds)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.request(method, _preserve_encoded_url(url), headers=headers, json=json_body) as resp:
                text = await resp.text()
                if resp.status >= 400:
                    msg = text.strip() or resp.reason or "IoT request failed"
                    try:
                        data = await resp.json(content_type=None)
                        if isinstance(data, dict) and data.get("message"):
                            msg = str(data["message"])
                    except Exception:
                        pass
                    raise IoTApiError(resp.status, msg)
                if not text.strip():
                    return {}
                return await resp.json(content_type=None)

    # ------------------------------------------------------------------
    # Unified Public Methods
    # ------------------------------------------------------------------
    async def health(self, actor: str = "bot") -> dict[str, Any]:
        if self.driver == "homeassistant":
            data = await self._request("GET", "/api/", actor=actor)
            devices = await self.list_devices(actor=actor)
            online = sum(1 for d in devices if d.get("online"))
            return {
                "status": "ok",
                "driver": "homeassistant",
                "version": "HA-REST",
                "message": data.get("message", "API running."),
                "totalDevices": len(devices),
                "onlineDevices": online,
            }
        data = await self._request("GET", "/api/v1/iot/health", actor=actor)
        data.setdefault("driver", "standard")
        return data

    async def list_devices(
        self,
        room: str = "",
        device_type: str = "",
        online_only: bool = False,
        actor: str = "bot",
    ) -> list[dict[str, Any]]:
        if self.driver == "homeassistant":
            raw = await self._request("GET", "/api/states", actor=actor)
            items = [self._ha_entity_to_device(st) for st in (raw or []) if isinstance(st, dict)]
            if room:
                items = [d for d in items if room.lower() in str(d.get("room", "")).lower()]
            if device_type:
                items = [d for d in items if device_type.lower() == str(d.get("type", "")).lower()]
            if online_only:
                items = [d for d in items if d.get("online")]
            return items

        params: dict[str, Any] = {}
        if room:
            params["room"] = room
        if device_type:
            params["type"] = device_type
        if online_only:
            params["online"] = "true"
        data = await self._request("GET", "/api/v1/iot/devices", actor=actor, params=params)
        if isinstance(data, list):
            return data
        return list(data.get("devices") or data.get("items") or [])

    async def get_device(self, device_id: str, actor: str = "bot") -> dict[str, Any]:
        safe_id = quote(device_id, safe="._:-")
        if self.driver == "homeassistant":
            st = await self._request("GET", f"/api/states/{safe_id}", actor=actor)
            return self._ha_entity_to_device(st)
        return await self._request("GET", f"/api/v1/iot/devices/{safe_id}", actor=actor)

    async def resolve_device(self, query: str, actor: str = "bot") -> dict[str, Any] | None:
        """Resolve exact device ID or fuzzy Chinese/English name to a single device dict."""
        clean = (query or "").strip()
        if not clean:
            return None
        try:
            direct = await self.get_device(clean, actor=actor)
            if direct and direct.get("id"):
                return direct
        except IoTApiError:
            pass
        devices = await self.list_devices(actor=actor)
        best: tuple[int, dict[str, Any]] | None = None
        for dev in devices:
            score = _match_score(
                clean,
                str(dev.get("id") or ""),
                str(dev.get("name") or ""),
                str(dev.get("room") or ""),
            )
            if score and (best is None or score > best[0]):
                best = (score, dev)
        return best[1] if best else None

    async def send_command(
        self,
        device_id: str,
        action: str,
        params: dict[str, Any] | None = None,
        actor: str = "bot",
    ) -> dict[str, Any]:
        if self.driver == "homeassistant":
            return await self._ha_send_command(device_id, action, params or {}, actor)
        safe_id = quote(device_id, safe="._:-")
        body = {
            "action": action.strip(),
            "params": params or {},
            "actor": actor,
        }
        return await self._request("POST", f"/api/v1/iot/devices/{safe_id}/command", actor=actor, json_body=body)

    async def list_scenes(self, actor: str = "bot") -> list[dict[str, Any]]:
        if self.driver == "homeassistant":
            raw = await self._request("GET", "/api/states", actor=actor)
            scenes: list[dict[str, Any]] = []
            for st in raw or []:
                eid = str(st.get("entity_id") or "")
                if eid.startswith(("scene.", "script.")):
                    attrs = st.get("attributes") or {}
                    scenes.append(
                        {
                            "id": eid,
                            "name": attrs.get("friendly_name") or eid,
                            "description": f"Home Assistant {eid.split('.', 1)[0]}",
                        }
                    )
            return scenes
        data = await self._request("GET", "/api/v1/iot/scenes", actor=actor)
        if isinstance(data, list):
            return data
        return list(data.get("scenes") or data.get("items") or [])

    async def resolve_scene(self, query: str, actor: str = "bot") -> dict[str, Any] | None:
        scenes = await self.list_scenes(actor=actor)
        best: tuple[int, dict[str, Any]] | None = None
        for sc in scenes:
            score = _match_score(query, str(sc.get("id") or ""), str(sc.get("name") or ""))
            if score and (best is None or score > best[0]):
                best = (score, sc)
        return best[1] if best else None

    async def trigger_scene(self, scene_id: str, actor: str = "bot") -> dict[str, Any]:
        if self.driver == "homeassistant":
            domain = scene_id.split(".", 1)[0] if "." in scene_id else "scene"
            service = "turn_on"
            await self._request(
                "POST",
                f"/api/services/{domain}/{service}",
                actor=actor,
                json_body={"entity_id": scene_id},
            )
            return {"ok": True, "sceneId": scene_id, "message": f"已触发 Home Assistant 场景 {scene_id}"}
        safe_id = quote(scene_id, safe="._:-")
        return await self._request("POST", f"/api/v1/iot/scenes/{safe_id}/trigger", actor=actor, json_body={"actor": actor})

    async def list_alerts(self, limit: int = 10, actor: str = "bot") -> list[dict[str, Any]]:
        if self.driver == "homeassistant":
            devices = await self.list_devices(actor=actor)
            alerts: list[dict[str, Any]] = []
            for d in devices:
                if not d.get("online"):
                    alerts.append(
                        {
                            "severity": "warning",
                            "deviceId": d.get("id"),
                            "deviceName": d.get("name"),
                            "message": "设备离线或状态不可用",
                            "timestamp": d.get("lastSeen", ""),
                        }
                    )
            return alerts[:limit]
        data = await self._request("GET", "/api/v1/iot/alerts", actor=actor, params={"limit": max(1, min(50, limit))})
        if isinstance(data, list):
            return data
        return list(data.get("alerts") or data.get("items") or [])

    # ------------------------------------------------------------------
    # Home Assistant Adapters
    # ------------------------------------------------------------------
    @staticmethod
    def _ha_entity_to_device(st: dict[str, Any]) -> dict[str, Any]:
        eid = str(st.get("entity_id") or "")
        domain = eid.split(".", 1)[0] if "." in eid else "custom"
        attrs = st.get("attributes") or {}
        raw_state = str(st.get("state") or "unknown")
        online = raw_state.lower() not in ("unavailable", "unknown")
        telemetry: dict[str, Any] = {}
        unit = attrs.get("unit_of_measurement")
        if unit:
            telemetry["reading"] = {"value": raw_state, "unit": unit}
        for key in ("temperature", "current_temperature", "humidity", "battery", "power", "brightness"):
            if key in attrs and attrs[key] is not None:
                telemetry[key] = {"value": attrs[key], "unit": ""}
        caps = ["turn_on", "turn_off", "toggle"] if domain in ("light", "switch", "fan", "climate") else []
        if domain == "lock":
            caps = ["lock", "unlock"]
        return {
            "id": eid,
            "name": str(attrs.get("friendly_name") or eid),
            "type": domain,
            "room": str(attrs.get("area") or attrs.get("room") or ""),
            "online": online,
            "dangerous": domain in ("lock", "alarm_control_panel"),
            "lastSeen": str(st.get("last_updated") or st.get("last_changed") or ""),
            "state": {"status": raw_state},
            "telemetry": telemetry,
            "capabilities": caps,
        }

    async def _ha_send_command(
        self,
        entity_id: str,
        action: str,
        params: dict[str, Any],
        actor: str,
    ) -> dict[str, Any]:
        domain = entity_id.split(".", 1)[0] if "." in entity_id else "homeassistant"
        service_map = {
            "on": "turn_on",
            "off": "turn_off",
            "open": "open_cover",
            "close": "close_cover",
        }
        service = service_map.get(action.lower(), action.lower())
        payload = {"entity_id": entity_id}
        payload.update(params)
        await self._request("POST", f"/api/services/{domain}/{service}", actor=actor, json_body=payload)
        return {
            "ok": True,
            "deviceId": entity_id,
            "action": service,
            "message": f"已调用 Home Assistant 服务 {domain}.{service}",
        }
