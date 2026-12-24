# astrbot_plugin_ops_iot_hub

[![AstrBot Plugin](https://img.shields.io/badge/AstrBot-Plugin%20v4-3b82f6.svg)](https://github.com/AstrBotDevs/AstrBot)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Ops & IoT Hub** 是一款面向 [AstrBot](https://github.com/AstrBotDevs/AstrBot) 的全能运维与物联网中枢插件，将 **服务器状态监控**、**网页可用性与站内/云盘桥接** 以及 **标准化物联网（IoT）设备遥测与控制 API** 统一集成到聊天机器人中，同时支持 **斜杠指令** 与 **14 个自然语言 LLM 工具**（可直接接入 AstrBot `active_agent` 每日定时汇报）。

---

## 核心功能

### 1. 服务器运行状态监控（零外部依赖，开箱即用）
- 实时采集 **CPU 使用率、1/5/15 分钟系统负载、内存可用量、多路径磁盘空间、主机与 AstrBot 进程运行时长及 RSS 内存占用**（兼容 Docker 容器与 Linux 宿主机）。
- 支持扫描 AstrBot 日志中的 `ERROR` / `CRITICAL` / `OOM` / 事件循环卡顿记录，并在输出前自动脱敏 `Bearer` / `sk-*` / `em_bot_*` 等敏感凭据。

### 2. 网页状态巡检与站点/云盘桥接
- **通用网页巡检（无需任何后端）**：支持任意 HTTP/HTTPS 网址的可用性检测，返回 **HTTP 状态码、响应延迟（ms）、页面标题与 HTTPS 证书剩余有效天数**。
- **次级管理员站点与云盘桥接（可选，兼容 EterMory `/api/v1/bot/**` 协议）**：
  - 使用独立 `HMAC-SHA256 + 90 秒时间窗 + Nonce 防重放` 鉴权，严禁复用主站管理员密码。
  - 支持读取清洗后的网站每日 PV/UV、同比变化、热门路径与扫描探测过滤数。
  - 支持修改/撤回站点寄语、创建博客草稿、二次确认发布/下线文章。
  - 支持云盘空间查询、列目录、**自然语言模糊查找并读取文本文件内容**、**聊天直传文件下载（超限自动签发 10 分钟一次性提取路径）** 以及 **随消息/引用上传附件到云盘**。

### 3. 标准化物联网（IoT）API 与双驱动支持
- **内置 `standard` 驱动（OpsIoT REST API v1，`/api/v1/iot/**`）**：
  - 本仓库完整定义了一套轻量、对嵌入式硬件友好的 IoT REST 规范（详见 [docs/IOT_API.md](docs/IOT_API.md)）。
  - 附带 **纯 Python 标准库零依赖参考网关**（[examples/iot_gateway_server.py](examples/iot_gateway_server.py)）和 **ESP32 上报与指令拉取固件示例**（[examples/esp32_iot_client.ino](examples/esp32_iot_client.ino)），5 分钟即可接入你自己的 ESP32 / 树莓派 / STM32 传感器与继电器。
  - 支持 `hmac`（防重放签名）、`bearer`、`apikey`、`none` 四种鉴权方式。
- **内置 `homeassistant` 驱动**：直接填 Home Assistant 地址与长期令牌，即可读取 `/api/states` 并调用 `/api/services` 控制智能家居与场景。
- **物理安全门禁**：被标记为 `dangerous: true` 的设备（如智能门锁、总电源继电器）或命中高危动作列表（`unlock`、`power_cut`、`reboot` 等）的指令，**强制触发 30 秒 4 位确认码（`确认 XXXX`）** 后才允许执行。

---

## 安装方式（AstrBot 插件）

### 方式一：通过 AstrBot WebUI 一键安装（推荐）
1. 打开 AstrBot 管理后台 -> **插件管理** -> **安装插件**。
2. 填入本仓库地址：
   ```text
   https://github.com/ZhuYaobangCN/astrbot_plugin_ops_iot_hub
   ```
3. 安装完成后，在插件配置页按需填写 `owner_ids`、`monitored_websites`、`site_bridge_*`、`iot_*` 即可（未配置的模块会自动跳过，互不影响）。

### 方式二：手动克隆到插件目录
```bash
cd /path/to/AstrBot/data/plugins
git clone https://github.com/ZhuYaobangCN/astrbot_plugin_ops_iot_hub.git
```
重启 AstrBot 或在 WebUI 重载插件即可生效。

---

## 指令速查

| 分组 | 指令 | 说明 |
| --- | --- | --- |
| 总览 | `/hub` · `/hub status` | 查看帮助 / 一键检测服务器、网页、桥接与 IoT 网关连通状态 |
| 服务器 | `/srv status` · `/srv logs [条数]` | 查看服务器 CPU/负载/内存/磁盘/运行时长与日志异常 |
| 网页 | `/web status` · `/web check <URL>` | 巡检已配置网址或探测单个网址状态码、延迟与 TLS 证书 |
| 站点 | `/site stats [天数]` · `/site tagline <寄语>` · `/site undo` | 网站 PV/UV 日报与寄语快捷修改/撤回 |
| 博客 | `/blog list` · `/blog draft 标题 \| 正文` · `/blog publish/unpublish <ID>` | 博客草稿与二次确认上下线 |
| 云盘 | `/pan space` · `/pan ls [目录]` · `/pan up [目录]` · `/pan get <路径或序号>` | 云盘空间、浏览、上传与下载 |
| 物联网 | `/iot status` · `/iot ls [房间]` · `/iot get <设备>` · `/iot set <设备> <动作> [k=v]` | 物联网设备查询与控制 |
| 物联网 | `/iot scenes` · `/iot scene <场景>` · `/iot alerts` | 场景联动触发与设备告警查看 |
| 确认 | `确认 XXXX` | 在 30 秒内确认高危写操作（发布/私密云盘/高危 IoT 动作） |

---

## 自然语言 LLM 工具（14 个）

开启 `enable_llm_tools: true` 后，直接在私聊中用自然语言即可触发（也支持直接接入 AstrBot `active_agent` 每日定时汇报）：

- **总览与服务器**：`hub_daily_brief`、`hub_server_status`
- **网页与站点**：`hub_web_status`、`hub_site_traffic`
- **云盘文件**：`hub_pan_space`、`hub_pan_list`、`hub_pan_read_file`、`hub_pan_send_file`、`hub_pan_upload_file`
- **物联网**：`hub_iot_list_devices`、`hub_iot_get_device`、`hub_iot_control_device`、`hub_iot_trigger_scene`、`hub_iot_alerts`

例如你可以直接对 Bot 说：
- “帮我看看服务器负载、内存还剩多少，顺便查下官网证书还有几天到期”
- “看看云盘里有哪些文件，把 `notes.txt` 里的内容读给我听 / 直接发给我”
- “看看卧室现在的温湿度，顺便把书桌台灯亮度调到 70%”
- “启动睡眠模式”

---

## 快速体验参考物联网网关

使用仓库内置的零依赖参考服务端，一条命令即可本地联调全部 IoT 能力：

```bash
python examples/iot_gateway_server.py \
  --host 127.0.0.1 \
  --port 18180 \
  --auth hmac \
  --token replace_with_a_32_char_random_secret_token
```

然后在 AstrBot 插件配置中填入：
- `iot_driver`: `standard`
- `iot_base_url`: `http://host.docker.internal:18180`（Docker 部署需在 `compose.yaml` 中添加 `extra_hosts: ["host.docker.internal:host-gateway"]`）
- `iot_auth_mode`: `hmac`
- `iot_token`: 与启动命令一致的密钥

完整接口规范请参阅 [docs/IOT_API.md](docs/IOT_API.md)。

---

## 安全模型

1. **私聊白名单**：所有写操作、云盘文件访问与 IoT 设备控制严格限制在 `owner_ids`（或 AstrBot `admins_id`）私聊会话中执行。
2. **高危二次确认**：博客发布/下线、私密云盘读写、高危 IoT 设备或危险动作必须 30 秒内输入一次性 4 位确认码。
3. **防重放 HMAC 签名**：站点桥接与 `standard` IoT 驱动默认采用 `HMAC-SHA256 + Timestamp + Nonce`，防止重放与未授权调用。
4. **日志脱敏**：日志巡检自动打码 `Bearer`、`sk-*`、`em_bot_*` 等密钥。

---

## 本地测试

```bash
python -m unittest discover -s tests -v
```

## License

[MIT](LICENSE) © 2026 ZhuYaobangCN
