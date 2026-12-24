# OpsIoT REST API v1 协议规范

`astrbot_plugin_ops_iot_hub` 定义了一套轻量、清晰、对嵌入式硬件（ESP32 / ESP8266 / 树莓派 / STM32+网卡）和自建后端极其友好的标准化物联网 HTTP JSON 协议（`/api/v1/iot/**`）。

只要你的硬件网关或后端实现以下接口，AstrBot 即可通过指令（`/iot ...`）与自然语言 LLM 工具无缝查询传感器遥测、下发控制命令、触发场景联动并接收异常告警（同时本插件也内置 `homeassistant` 驱动，可直接对接 Home Assistant）。

---

## 1. 鉴权规范（Auth）

支持 4 种模式（通过插件配置 `iot_auth_mode` 切换）：

| 模式 | 请求头 | 适用场景 |
| --- | --- | --- |
| `hmac`（推荐） | `X-Bot-Timestamp`、`X-Bot-Nonce`、`X-Bot-Signature`、`X-Bot-Actor` | 跨容器 / 公网安全调用，防重放 |
| `bearer` | `Authorization: Bearer <token>` | 通用 REST 网关 |
| `apikey` | `X-API-Key: <token>` | 轻量单片机 / 局域网网关 |
| `none` | 仅 `X-Bot-Actor` | 纯内网开发调试 |

### `hmac` 签名算法
与站点次级管理员桥接一致，使用 `HMAC-SHA256(secret, canonical)` 输出小写十六进制字符串，规范串为 5 行 `\n` 拼接：

```text
{unix_timestamp_seconds}
{random_nonce}
{HTTP_METHOD_UPPERCASE}
{request_path}
{raw_query_string}
```

服务端应校验：
1. `|now - timestamp| <= 90` 秒；
2. 同一 `nonce` 在 90 秒内不可重复使用；
3. 使用恒定时间比较校验签名。

---

## 2. 核心接口定义

### 2.1 网关健康检查
`GET /api/v1/iot/health`

```json
{
  "status": "ok",
  "version": "1.0.0",
  "totalDevices": 3,
  "onlineDevices": 3,
  "timestamp": "2026-12-24T15:00:00Z"
}
```

### 2.2 设备列表
`GET /api/v1/iot/devices?room=bedroom&type=light&online=true`

```json
{
  "devices": [
    {
      "id": "esp32-desk-01",
      "name": "书桌温湿度与台灯",
      "type": "light",
      "room": "bedroom",
      "online": true,
      "dangerous": false,
      "lastSeen": "2026-12-24T15:00:00Z",
      "state": {
        "power": "on",
        "brightness": 80
      },
      "telemetry": {
        "temperature": { "value": 24.6, "unit": "°C" },
        "humidity": { "value": 48, "unit": "%" },
        "rssi": { "value": -58, "unit": "dBm" }
      },
      "capabilities": ["turn_on", "turn_off", "toggle", "set_brightness"]
    }
  ]
}
```

> **安全约定**：如果某设备涉及物理安全（如门锁、电源总闸、服务器断电继电器），请将 `"dangerous": true`。AstrBot 插件在收到对该设备的控制请求时，会自动强制触发 30 秒 `确认 XXXX` 二次确认门禁。

### 2.3 单设备详情
`GET /api/v1/iot/devices/{device_id}`

返回单个 Device 对象；若不存在返回 HTTP `404` 及 `{"code": 404, "message": "Device not found"}`。

### 2.4 下发控制指令
`POST /api/v1/iot/devices/{device_id}/command`

Request:
```json
{
  "action": "turn_on",
  "params": {
    "brightness": 75
  },
  "actor": "owner_id"
}
```

Response (`200 OK`):
```json
{
  "ok": true,
  "deviceId": "esp32-desk-01",
  "action": "turn_on",
  "state": {
    "power": "on",
    "brightness": 75
  },
  "message": "台灯已开启，亮度设为 75%"
}
```

### 2.5 设备遥测上报（硬件节点 -> 网关）
`POST /api/v1/iot/devices/{device_id}/telemetry`

供 ESP32 / 树莓派等边缘节点周期性上报心跳与传感器读数（参考 `examples/esp32_iot_client.ino`）：

```json
{
  "name": "书桌温湿度与台灯",
  "type": "light",
  "room": "bedroom",
  "state": { "power": "on", "brightness": 75 },
  "telemetry": {
    "temperature": { "value": 24.8, "unit": "°C" },
    "humidity": { "value": 47, "unit": "%" },
    "rssi": { "value": -56, "unit": "dBm" }
  }
}
```

Response 可选返回待边缘节点执行的下发指令队列 `pendingCommands`（方便无公网 IP 的 ESP32 采用长轮询/短轮询拉取控制指令）：

```json
{
  "ok": true,
  "deviceId": "esp32-desk-01",
  "pendingCommands": [
    { "action": "turn_off", "params": {} }
  ]
}
```

### 2.6 场景列表与触发
- `GET /api/v1/iot/scenes` -> `{"scenes": [{"id": "sleep_mode", "name": "睡眠模式", "description": "关闭主灯并调暗床头灯"}]}`
- `POST /api/v1/iot/scenes/{scene_id}/trigger` -> `{"ok": true, "sceneId": "sleep_mode", "message": "已执行睡眠模式"}`

### 2.7 告警列表
`GET /api/v1/iot/alerts?limit=10`

```json
{
  "alerts": [
    {
      "severity": "warning",
      "deviceId": "rack-sensor-01",
      "deviceName": "机柜温度传感器",
      "message": "机柜温度达到 42.5°C（超过阈值 40°C）",
      "timestamp": "2026-12-24T14:58:12Z",
      "acknowledged": false
    }
  ]
}
```

---

## 3. 零依赖参考网关与硬件示例

- 参考网关（纯 Python 3 标准库，一键启动）：[examples/iot_gateway_server.py](../examples/iot_gateway_server.py)
- ESP32 上报与指令拉取固件示例：[examples/esp32_iot_client.ino](../examples/esp32_iot_client.ino)
