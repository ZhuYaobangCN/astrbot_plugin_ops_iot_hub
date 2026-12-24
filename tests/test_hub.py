"""Unit & live HTTP integration tests for astrbot_plugin_ops_iot_hub."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import importlib.util
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.request import Request, urlopen

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN_ROOT))
sys.path.insert(0, str(PLUGIN_ROOT / "examples"))

import formatters  # noqa: E402
import iot_client  # noqa: E402
import iot_gateway_server  # noqa: E402
import server_monitor  # noqa: E402
import site_client  # noqa: E402
import web_monitor  # noqa: E402

HAS_AIOHTTP = importlib.util.find_spec("aiohttp") is not None


class TestServerMonitor(unittest.TestCase):
    def test_collect_server_status_returns_structured_metrics(self):
        info = asyncio.run(server_monitor.collect_server_status(disk_paths=[str(PLUGIN_ROOT)]))
        self.assertTrue(info["hostname"])
        self.assertGreaterEqual(info["cpuCores"], 1)
        self.assertGreaterEqual(info["processUptimeSeconds"], 0.0)
        self.assertTrue(len(info["disks"]) >= 1)
        rendered = formatters.format_server_status(info)
        self.assertIn("服务器状态", rendered)
        self.assertIn("磁盘", rendered)

    def test_log_scanner_extracts_anomalies_and_redacts_secrets(self):
        with tempfile.TemporaryDirectory() as td:
            log_file = Path(td) / "test.log"
            log_file.write_text(
                "\n".join(
                    [
                        "2026-12-24 INFO normal boot ok",
                        "2026-12-24 ERROR upstream failed Authorization: Bearer secret_token_1234567890",
                        "2026-12-24 CRITICAL key sk-abcdef1234567890 leaked? em_bot_verysecretkey123456",
                    ]
                ),
                encoding="utf-8",
            )
            rep = server_monitor.scan_recent_log_anomalies(str(log_file), max_lines=5)
            self.assertTrue(rep["found"])
            self.assertEqual(rep["anomalyCount"], 2)
            joined = "\n".join(rep["anomalies"])
            self.assertNotIn("secret_token_1234567890", joined)
            self.assertNotIn("sk-abcdef1234567890", joined)
            self.assertNotIn("em_bot_verysecretkey123456", joined)
            self.assertIn("Bearer ***", joined)
            self.assertIn("sk-***", joined)
            self.assertIn("em_bot_***", joined)


class TestWebMonitorAndSiteBridge(unittest.TestCase):
    def test_normalize_probe_url(self):
        self.assertEqual(web_monitor.normalize_probe_url("example.com"), "https://example.com")
        self.assertEqual(web_monitor.normalize_probe_url("http://127.0.0.1:8080/health"), "http://127.0.0.1:8080/health")
        with self.assertRaises(ValueError):
            web_monitor.normalize_probe_url("file:///etc/passwd")

    def test_site_client_hmac_and_nested_query_preservation(self):
        secret = "em_bot_unit_test_secret_token_0123456789"
        ts = 1766570000
        nonce = "nonce12345678"
        canonical = site_client.canonical_string(ts, nonce, "get", "/api/v1/bot/pan/download", "path=public%2Fdemo.txt")
        expected = hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
        self.assertEqual(
            site_client.sign_request(secret, ts, nonce, "get", "/api/v1/bot/pan/download", "path=public%2Fdemo.txt"),
            expected,
        )
        client = site_client.SiteBridgeClient("http://127.0.0.1:18179", secret)
        q = client._encode_query({"path": "public/sub/demo.txt"})
        self.assertEqual(q, "path=public%2Fsub%2Fdemo.txt")
        preserved = client._preserve_encoded_url(f"{client.base_url}/api/v1/bot/pan/download?{q}")
        self.assertIn("public%2Fsub%2Fdemo.txt", str(preserved))

    def test_formatters_all_domains(self):
        self.assertIn("在线", formatters.format_web_probes([{"url": "https://example.com", "ok": True, "status": 200, "latencyMs": 42, "tlsDaysLeft": 60, "title": "Example"}]))
        self.assertIn("PV 120 / UV 45（较昨日 +20%）", formatters.format_daily_stats({
            "date": "2026-12-24", "pv": 120, "uv": 45, "yesterdayPv": 100, "yesterdayUv": 40,
            "pvDeltaPercent": 20, "sections": {"site": 100, "pan": 15, "presentation": 5},
            "topPaths": [{"path": "/", "count": 90}], "status4xx": 3, "status5xx": 0, "filteredScanners": 88,
            "panUploadsToday": 1, "panDownloadsToday": 2,
        }))
        self.assertIn("已用 0 B / 上限 10.0 GB", formatters.format_pan_space({
            "defaultProvider": "onedrive",
            "providers": [{"id": "local", "configured": True}, {"id": "onedrive", "configured": True}],
            "maxUploadBytes": 67108864,
            "localStorage": {"usedBytes": 0, "capacityBytes": 10737418240, "availableBytes": 10737418240},
        }))


class TestIoTGatewayAndClient(unittest.TestCase):
    def setUp(self) -> None:
        self.token = "iot_test_secret_token_with_enough_length_12345"
        self.srv, self.gw = iot_gateway_server.start_gateway_server("127.0.0.1", 0, auth_mode="hmac", token=self.token)
        self.port = self.srv.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()

    def _signed_urllib_json(self, method: str, path: str, query: str = "", body: dict | None = None, token: str | None = None):
        ts = int(time.time())
        nonce = f"n{int(time.time() * 1000000)}"
        sig = site_client.sign_request(token or self.token, ts, nonce, method, path, query)
        url = f"{self.base_url}{path}" + (f"?{query}" if query else "")
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = Request(
            url,
            data=data,
            method=method,
            headers={
                "Content-Type": "application/json",
                "X-Bot-Timestamp": str(ts),
                "X-Bot-Nonce": nonce,
                "X-Bot-Signature": sig,
                "X-Bot-Actor": "unittest",
            },
        )
        with urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_reference_gateway_hmac_and_telemetry_flow_stdlib(self):
        status, health = self._signed_urllib_json("GET", "/api/v1/iot/health")
        self.assertEqual(status, 200)
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["totalDevices"], 3)

        status, cmd_res = self._signed_urllib_json(
            "POST", "/api/v1/iot/devices/esp32-desk-01/command", body={"action": "turn_off", "params": {"brightness": 0}}
        )
        self.assertEqual(status, 200)
        self.assertEqual(cmd_res["state"]["power"], "off")

        # Edge node pushes hot temperature -> triggers alert AND drains pending command queue
        status, tele_res = self._signed_urllib_json(
            "POST",
            "/api/v1/iot/devices/esp32-desk-01/telemetry",
            body={"telemetry": {"temperature": {"value": 43.2, "unit": "°C"}}},
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(tele_res["pendingCommands"]), 1)
        self.assertEqual(tele_res["pendingCommands"][0]["action"], "turn_off")

        status, alerts = self._signed_urllib_json("GET", "/api/v1/iot/alerts", query="limit=5")
        self.assertEqual(status, 200)
        self.assertEqual(len(alerts["alerts"]), 1)
        self.assertIn("43.2", alerts["alerts"][0]["message"])

        # Bad signature must fail with 401
        from urllib.error import HTTPError
        with self.assertRaises(HTTPError) as ctx:
            self._signed_urllib_json("GET", "/api/v1/iot/health", token="wrong_secret_token_000000000000")
        self.assertEqual(ctx.exception.code, 401)
        ctx.exception.close()

    @unittest.skipUnless(HAS_AIOHTTP, "aiohttp is not installed in local test interpreter")
    def test_async_iot_client_full_workflow(self):
        client = iot_client.IoTClient(self.base_url, self.token, driver="standard", auth_mode="hmac")

        async def run():
            h = await client.health(actor="owner")
            self.assertEqual(h["status"], "ok")
            dev = await client.resolve_device("书桌", actor="owner")
            self.assertIsNotNone(dev)
            self.assertEqual(dev["id"], "esp32-desk-01")
            res = await client.send_command(dev["id"], "turn_off", actor="owner")
            self.assertTrue(res["ok"])
            sc = await client.resolve_scene("专注工作", actor="owner")
            self.assertIsNotNone(sc)
            trig = await client.trigger_scene(sc["id"], actor="owner")
            self.assertTrue(trig["ok"])
            dev_after = await client.get_device("esp32-desk-01", actor="owner")
            self.assertEqual(dev_after["state"]["power"], "on")
            self.assertEqual(dev_after["state"]["brightness"], 90)

        asyncio.run(run())

    def test_homeassistant_adapter_maps_dangerous_lock_and_offline_sensor(self):
        lock_dev = iot_client.IoTClient._ha_entity_to_device(
            {
                "entity_id": "lock.front_door",
                "state": "locked",
                "attributes": {"friendly_name": "入户智能门锁"},
            }
        )
        self.assertTrue(lock_dev["dangerous"])
        self.assertTrue(lock_dev["online"])
        self.assertIn("unlock", lock_dev["capabilities"])

        sensor_dev = iot_client.IoTClient._ha_entity_to_device(
            {
                "entity_id": "sensor.desk_temp",
                "state": "unavailable",
                "attributes": {"friendly_name": "书桌温度", "unit_of_measurement": "°C"},
            }
        )
        self.assertFalse(sensor_dev["online"])
        self.assertFalse(sensor_dev["dangerous"])


if __name__ == "__main__":
    unittest.main()
