"""
astrbot_plugin_ops_iot_hub - AstrBot Ops & IoT Hub Plugin.

Unifies three operational domains inside AstrBot (commands + natural-language LLM tools):
1. Server Status: Host/container CPU, load, memory, disk, uptime, AstrBot RSS & log anomaly scan.
2. Website Status & Cloud Drive:
   - Generic HTTP/HTTPS availability, latency & TLS cert expiry probing for any URL.
   - Optional HMAC-SHA256 Secondary-Admin Bridge (EterMory `/api/v1/bot/**`) for daily traffic,
     safe blog/tagline/anime/talk operations, and bidirectional Cloud Drive file read/send/upload.
3. Unified IoT API:
   - Standard OpsIoT REST API v1 (`/api/v1/iot/**`) for ESP32/Raspberry Pi/custom gateways
     and Home Assistant REST API driver, with fuzzy device matching & 30s dangerous-action confirmation.
"""

from __future__ import annotations

import json
import re
import secrets
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import urlparse

import aiohttp

from astrbot.api import AstrBotConfig, logger
from astrbot.api.event import AstrMessageEvent, MessageChain, filter
from astrbot.api.message_components import File, Image, Record, Video
from astrbot.api.star import Context, Star, register

from .formatters import (
    format_bytes,
    format_daily_stats,
    format_iot_alerts,
    format_iot_device_detail,
    format_iot_devices,
    format_iot_scenes,
    format_log_anomalies,
    format_pan_list,
    format_pan_space,
    format_recent_stats,
    format_server_status,
    format_web_probes,
)
from .iot_client import IoTApiError, IoTClient
from .server_monitor import collect_server_status, scan_recent_log_anomalies
from .site_client import SiteBridgeClient, SiteBridgeError
from .web_monitor import probe_website, probe_websites

CONFIRM_TTL_SECONDS = 30.0
TEXT_READ_EXTENSIONS = {
    ".txt", ".md", ".markdown", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
    ".csv", ".tsv", ".log", ".xml", ".html", ".htm", ".css", ".js", ".mjs", ".ts", ".vue",
    ".py", ".java", ".kt", ".go", ".rs", ".c", ".h", ".cpp", ".hpp", ".sh", ".bash", ".ps1",
    ".sql", ".env", ".gitignore", ".properties", ".rst", ".tex",
}
IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp"}


@dataclass
class PendingConfirmation:
    code: str
    actor: str
    summary: str
    expires_at: float
    action: Callable[[], Awaitable[str]]


@register(
    "astrbot_plugin_ops_iot_hub",
    "ZhuYaobangCN",
    "AstrBot 运维与物联网中枢插件：服务器状态监控、网页可用性与站内/云盘桥接，以及标准化物联网设备遥测与控制 API。",
    "1.0.0",
    "https://github.com/ZhuYaobangCN/astrbot_plugin_ops_iot_hub",
)
class OpsIoTHubPlugin(Star):
    def __init__(self, context: Context, config: AstrBotConfig | dict[str, Any] | None = None):
        super().__init__(context)
        self.config: dict[str, Any] = config if config is not None else {}
        self._pending: dict[str, PendingConfirmation] = {}
        self._last_tagline: dict[str, str] = {}
        self._last_pan_listing: dict[str, list[dict[str, Any]]] = {}
        self._last_pan_provider: dict[str, str] = {}

    # ------------------------------------------------------------------
    # Clients & Security Helpers
    # ------------------------------------------------------------------
    def _site_client(self) -> SiteBridgeClient:
        return SiteBridgeClient(
            base_url=str(self.config.get("site_bridge_url", "")),
            token=str(self.config.get("site_bridge_token", "")),
            timeout_seconds=int(self.config.get("timeout_seconds", 20) or 20),
        )

    def _iot_client(self) -> IoTClient:
        return IoTClient(
            base_url=str(self.config.get("iot_base_url", "")),
            token=str(self.config.get("iot_token", "")),
            driver=str(self.config.get("iot_driver", "standard") or "standard"),
            auth_mode=str(self.config.get("iot_auth_mode", "hmac") or "hmac"),
            timeout_seconds=int(self.config.get("timeout_seconds", 20) or 20),
        )

    def _sender_id(self, event: AstrMessageEvent) -> str:
        try:
            return str(event.get_sender_id() or "").strip()
        except Exception:
            return ""

    def _is_group(self, event: AstrMessageEvent) -> bool:
        try:
            if event.get_group_id():
                return True
        except Exception:
            pass
        umo = str(getattr(event, "unified_msg_origin", "") or "")
        return ":GroupMessage:" in umo

    def _is_owner(self, event: AstrMessageEvent) -> bool:
        owners = [str(x).strip() for x in (self.config.get("owner_ids") or []) if str(x).strip()]
        sid = self._sender_id(event)
        if owners:
            return bool(sid and sid in owners)
        try:
            return bool(event.is_admin())
        except Exception:
            return False

    def _is_cron_admin(self, event: AstrMessageEvent) -> bool:
        try:
            meta = getattr(event, "platform_meta", None)
            if getattr(meta, "name", "") == "cron" and bool(event.is_admin()):
                return True
        except Exception:
            pass
        return False

    def _require_owner_dm(self, event: AstrMessageEvent) -> str | None:
        if not self._is_owner(event):
            return "无权限：该操作仅限已授权的主人 / 管理员执行。"
        if self._is_group(event):
            return "为保护服务器、站点与物联网设备安全，管理及控制指令仅限私聊执行。"
        return None

    def _require_read_access(self, event: AstrMessageEvent) -> str | None:
        if self._is_cron_admin(event):
            return None
        if not self._is_owner(event):
            return "无权限：仅主人 / 管理员可查询运行状态。"
        if self._is_group(event) and not bool(self.config.get("allow_group_read_status", False)):
            return "群聊只读状态展示未开启，请在私聊中使用。"
        return None

    def _queue_confirm(
        self,
        actor: str,
        summary: str,
        action: Callable[[], Awaitable[str]],
    ) -> str:
        now = time.monotonic()
        self._pending = {k: v for k, v in self._pending.items() if v.expires_at > now}
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        code = "".join(secrets.choice(alphabet) for _ in range(4))
        self._pending[actor] = PendingConfirmation(
            code=code,
            actor=actor,
            summary=summary,
            expires_at=now + CONFIRM_TTL_SECONDS,
            action=action,
        )
        return f"待确认高危操作：{summary}\n请在 30 秒内回复「确认 {code}」执行。"

    def _is_dangerous_iot(self, device: dict[str, Any], action: str) -> bool:
        if bool(device.get("dangerous")):
            return True
        act = (action or "").strip().lower()
        rules = [
            str(x).strip().lower()
            for x in (self.config.get("iot_dangerous_actions") or ["unlock", "open_door", "power_cut", "reboot", "factory_reset", "disarm"])
            if str(x).strip()
        ]
        return any(r == act or r in act for r in rules)

    @staticmethod
    def _parse_kv_params(tokens: list[str]) -> dict[str, Any]:
        params: dict[str, Any] = {}
        for tok in tokens:
            if "=" not in tok:
                continue
            k, v = tok.split("=", 1)
            k = k.strip()
            v = v.strip()
            if not k:
                continue
            low = v.lower()
            if low in ("true", "false"):
                params[k] = low == "true"
            elif re.fullmatch(r"-?\d+", v):
                params[k] = int(v)
            elif re.fullmatch(r"-?\d+\.\d+", v):
                params[k] = float(v)
            else:
                params[k] = v
        return params

    # ------------------------------------------------------------------
    # Cloud Drive Helpers
    # ------------------------------------------------------------------
    def _is_private_path(self, path: str) -> bool:
        p = path.strip().lstrip("/").lower()
        return p == "private" or p.startswith("private/")

    def _resolve_pan_target(self, actor: str, raw_target: str, explicit_provider: str = "") -> tuple[str, str]:
        target = raw_target.strip().strip("`\"'")
        provider = explicit_provider.strip()
        if target.isdigit():
            idx = int(target)
            cached = self._last_pan_listing.get(actor) or []
            if 1 <= idx <= len(cached):
                entry = cached[idx - 1]
                target = str(entry.get("path") or "")
                if not provider:
                    provider = self._last_pan_provider.get(actor, "")
        return target, provider

    @staticmethod
    def _match_entry_score(query: str, name: str, path: str) -> int:
        q = query.strip().lower()
        n = name.lower()
        p = path.lower()
        if not q:
            return 0
        if p == q or n == q:
            return 100
        if n.startswith(q):
            return 80
        if q in n or q in p:
            return 60
        tokens = [t for t in re.split(r"[\s_\-./]+", q) if t]
        if tokens and all(t in n or t in p for t in tokens):
            return 45 + min(15, len(tokens) * 3)
        return 0

    async def _resolve_pan_path_smart(
        self,
        actor: str,
        raw_target: str,
        explicit_provider: str = "",
    ) -> tuple[str, str, dict[str, Any] | None]:
        target, provider = self._resolve_pan_target(actor, raw_target, explicit_provider)
        if not target:
            return "", provider, None
        client = self._site_client()
        direct_candidates = [target]
        if "/" not in target and not target.lower().startswith(("public", "private")):
            direct_candidates.append(f"public/{target}")
        for cand in direct_candidates:
            if self._is_private_path(cand) and not bool(self.config.get("allow_private_pan", False)):
                continue
            try:
                meta = await client.pan_stat(cand, provider=provider, actor=actor)
                if meta and not meta.get("directory"):
                    return str(meta.get("path") or cand), provider, meta
            except SiteBridgeError:
                pass

        best: tuple[int, str, str] | None = None
        cached_provider = provider or self._last_pan_provider.get(actor, "")
        for entry in self._last_pan_listing.get(actor) or []:
            if entry.get("directory"):
                continue
            epath = str(entry.get("path") or "")
            ename = str(entry.get("name") or "")
            if self._is_private_path(epath) and not bool(self.config.get("allow_private_pan", False)):
                continue
            score = self._match_entry_score(target, ename, epath)
            if score and (best is None or score > best[0]):
                best = (score, epath, cached_provider)

        if best is None:
            roots = ["public"]
            if bool(self.config.get("allow_private_pan", False)) and "private" in target.lower():
                roots.append("private")
            for root in roots:
                try:
                    page = await client.pan_list(path=root, provider=provider, size=100, actor=actor)
                except SiteBridgeError:
                    continue
                resolved_prov = str(page.get("provider") or provider)
                items = page.get("items") or []
                for entry in items:
                    if entry.get("directory"):
                        continue
                    epath = str(entry.get("path") or "")
                    ename = str(entry.get("name") or "")
                    score = self._match_entry_score(target, ename, epath)
                    if score and (best is None or score > best[0]):
                        best = (score, epath, resolved_prov)
                if best is None:
                    for sub in [e for e in items if e.get("directory")][:8]:
                        sub_path = str(sub.get("path") or "")
                        if not sub_path:
                            continue
                        try:
                            sub_page = await client.pan_list(path=sub_path, provider=resolved_prov, size=50, actor=actor)
                        except SiteBridgeError:
                            continue
                        for entry in sub_page.get("items") or []:
                            if entry.get("directory"):
                                continue
                            epath = str(entry.get("path") or "")
                            ename = str(entry.get("name") or "")
                            score = self._match_entry_score(target, ename, epath)
                            if score and (best is None or score > best[0]):
                                best = (score, epath, resolved_prov)

        if best is None:
            return target, provider, None
        _, matched_path, matched_prov = best
        try:
            meta = await client.pan_stat(matched_path, provider=matched_prov, actor=actor)
        except SiteBridgeError:
            meta = None
        return matched_path, matched_prov, meta

    @staticmethod
    def _guess_name(source: str, fallback: str) -> str:
        tail = Path(urlparse(source).path).name if source.startswith(("http://", "https://")) else Path(source).name
        tail = re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", tail).strip()
        return tail if tail and len(tail) <= 180 else fallback

    def _extract_attachment(self, event: AstrMessageEvent) -> tuple[str, str] | None:
        components: list[Any] = []
        try:
            components.extend(event.get_messages() or [])
        except Exception:
            pass
        for comp in list(components):
            chain = getattr(comp, "chain", None)
            if isinstance(chain, list):
                components.extend(chain)
        for comp in components:
            if isinstance(comp, File):
                src = str(getattr(comp, "url", "") or getattr(comp, "file_", "") or getattr(comp, "file", "") or "").strip()
                name = str(getattr(comp, "name", "") or "").strip()
                if src:
                    return src, name or self._guess_name(src, "upload.bin")
            elif isinstance(comp, Image):
                src = str(getattr(comp, "url", "") or getattr(comp, "file", "") or "").strip()
                if src:
                    return src, self._guess_name(src, "image.png")
            elif isinstance(comp, Video):
                src = str(getattr(comp, "url", "") or getattr(comp, "file", "") or "").strip()
                if src:
                    return src, self._guess_name(src, "video.mp4")
            elif isinstance(comp, Record):
                src = str(getattr(comp, "url", "") or getattr(comp, "file", "") or "").strip()
                if src:
                    return src, self._guess_name(src, "audio.wav")
        return None

    async def _fetch_attachment_bytes(self, source: str, max_bytes: int) -> bytes:
        if source.startswith(("http://", "https://")):
            timeout = aiohttp.ClientTimeout(total=120)
            buf = bytearray()
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.get(source) as resp:
                    if resp.status >= 400:
                        raise SiteBridgeError(resp.status, "拉取聊天附件失败")
                    async for chunk in resp.content.iter_chunked(65536):
                        buf.extend(chunk)
                        if len(buf) > max_bytes:
                            raise SiteBridgeError(413, f"附件体积超过上传上限（{format_bytes(max_bytes)}）")
            return bytes(buf)
        local = Path(source)
        if not local.is_file():
            raise SiteBridgeError(400, "未读取到有效的本地附件文件")
        if local.stat().st_size > max_bytes:
            raise SiteBridgeError(413, f"附件体积超过上传上限（{format_bytes(max_bytes)}）")
        return local.read_bytes()

    def _format_temp_download_hint(self, temp_view: dict[str, Any]) -> str:
        domain = str(self.config.get("site_display_domain", "example.com") or "example.com").strip()
        token = temp_view.get("token", "")
        name = temp_view.get("name", "")
        size = format_bytes(temp_view.get("size"))
        if bool(self.config.get("allow_url_links", False)):
            return f"文件「{name}」（{size}）已生成 10 分钟一次性下载链接：\nhttps://{domain}/api/v1/pan/temp/{token}"
        return f"文件「{name}」（{size}）已生成 10 分钟一次性提取路径（未带协议头以规避平台链接拦截）：\n{domain}/api/v1/pan/temp/{token}"

    async def _deliver_pan_file(
        self,
        event: AstrMessageEvent,
        actor: str,
        remote_path: str,
        resolved_provider: str,
        meta: dict[str, Any] | None = None,
    ) -> tuple[bool, str]:
        client = self._site_client()
        if meta is None:
            meta = await client.pan_stat(remote_path, provider=resolved_provider, actor=actor)
        if meta.get("directory"):
            return False, f"「{remote_path}」是目录，请使用 /pan ls {remote_path} 浏览。"
        size = int(meta.get("size") or 0)
        direct_limit = max(1, int(self.config.get("direct_send_max_mb", 20) or 20)) * 1024 * 1024
        if size > direct_limit:
            temp = await client.pan_temp_link(remote_path, provider=resolved_provider, ttl_seconds=600, actor=actor)
            return False, self._format_temp_download_hint(temp)

        fname = self._guess_name(str(meta.get("name") or remote_path), "download.bin")
        tmp_dir = Path(tempfile.mkdtemp(prefix="ops_hub_pan_"))
        local_file = tmp_dir / fname
        try:
            await client.download_to_path(
                remote_path,
                local_file,
                actor=actor,
                provider=resolved_provider or None,
                max_bytes=direct_limit,
            )
            try:
                await event.send(MessageChain([File(name=fname, file=str(local_file))]))
                return True, f"已直接发送云盘文件「{fname}」（{format_bytes(size)}，路径：{remote_path}）。"
            except Exception as send_err:
                if local_file.suffix.lower() in IMAGE_EXTENSIONS:
                    try:
                        await event.send(MessageChain([Image.fromFileSystem(str(local_file))]))
                        return True, f"已以图片形式发送云盘文件「{fname}」（{format_bytes(size)}）。"
                    except Exception:
                        pass
                logger.warning("[ops_iot_hub] direct file send failed, falling back to temp token: %s", send_err)
                temp = await client.pan_temp_link(remote_path, provider=resolved_provider, ttl_seconds=600, actor=actor)
                return False, self._format_temp_download_hint(temp)
        finally:
            try:
                if local_file.exists():
                    local_file.unlink(missing_ok=True)
                tmp_dir.rmdir()
            except OSError:
                pass

    # ------------------------------------------------------------------
    # Confirmation Listener (`确认 XXXX`)
    # ------------------------------------------------------------------
    @filter.regex(r"^(?:/)?确认\s+([A-Za-z0-9]{4})$")
    async def on_confirm(self, event: AstrMessageEvent):
        if self._is_group(event) or not self._is_owner(event):
            return
        actor = self._sender_id(event)
        pending = self._pending.get(actor)
        if not pending:
            yield event.plain_result("当前没有待确认的操作。")
            return
        if pending.expires_at <= time.monotonic():
            self._pending.pop(actor, None)
            yield event.plain_result("确认码已过期，请重新发起指令。")
            return
        m = re.match(r"^(?:/)?确认\s+([A-Za-z0-9]{4})$", event.message_str.strip())
        supplied = m.group(1).upper() if m else ""
        if supplied != pending.code:
            yield event.plain_result("确认码不匹配，请核对后重试。")
            return
        self._pending.pop(actor, None)
        try:
            yield event.plain_result(await pending.action())
        except (SiteBridgeError, IoTApiError) as err:
            yield event.plain_result(f"执行失败：{err.message}")
        except Exception as exc:
            logger.exception("[ops_iot_hub] confirm action failed")
            yield event.plain_result(f"执行异常：{exc}")

    # ------------------------------------------------------------------
    # /hub Overview
    # ------------------------------------------------------------------
    @filter.command("hub")
    async def cmd_hub(self, event: AstrMessageEvent, sub: str = ""):
        """查看 Ops & IoT Hub 帮助或模块连通总览"""
        if err := self._require_read_access(event):
            yield event.plain_result(err)
            return
        if sub.strip().lower() in ("ping", "status"):
            lines = ["Ops & IoT Hub 模块连通状态："]
            lines.append("- 服务器监控：就绪（本地直采）")
            monitored = self.config.get("monitored_websites") or []
            lines.append(f"- 网页巡检：已配置 {len(monitored)} 个网址")
            sc = self._site_client()
            if sc.configured():
                try:
                    ping = await sc.ping(actor=self._sender_id(event))
                    lines.append(f"- 站点/云盘桥接：在线（{ping.get('siteName', 'Site')} · 云盘={'开' if ping.get('panEnabled') else '关'}）")
                except SiteBridgeError as e:
                    lines.append(f"- 站点/云盘桥接：异常（{e.message}）")
            else:
                lines.append("- 站点/云盘桥接：未配置")
            ic = self._iot_client()
            if ic.configured():
                try:
                    ih = await ic.health(actor=self._sender_id(event))
                    lines.append(
                        f"- 物联网网关 [{ih.get('driver', ic.driver)}]：在线"
                        f"（在线设备 {ih.get('onlineDevices', '?')}/{ih.get('totalDevices', '?')}）"
                    )
                except IoTApiError as e:
                    lines.append(f"- 物联网网关：异常（{e.message}）")
            else:
                lines.append("- 物联网网关：未配置")
            yield event.plain_result("\n".join(lines))
            return

        yield event.plain_result(
            "Ops & IoT Hub 指令清单（支持指令或直接自然语言私聊触发）：\n"
            "- /hub status — 查看所有模块连通状态\n"
            "- /srv status | /srv logs [条数] — 服务器负载/内存/磁盘与日志异常\n"
            "- /web status | /web check <URL> — 网站 HTTP 状态、延迟与 TLS 证书剩余天数\n"
            "- /site stats [天数] | tagline <寄语> | undo — 站点访问量与寄语管理\n"
            "- /blog list | draft | publish | unpublish — 博客草稿与上下线\n"
            "- /pan space | ls | up | get | key — 云盘文件浏览、读取、上传与下载\n"
            "- /iot status | ls | get | set | scenes | scene | alerts — 物联网设备遥测与控制"
        )

    # ------------------------------------------------------------------
    # Pillar 1: Server Status Commands (`/srv`)
    # ------------------------------------------------------------------
    @filter.command_group("srv")
    def srv_group(self):
        """服务器运行状态与日志巡检"""

    @srv_group.command("status")
    async def cmd_srv_status(self, event: AstrMessageEvent):
        if err := self._require_read_access(event):
            yield event.plain_result(err)
            return
        disks = self.config.get("server_disk_paths") or ["/"]
        info = await collect_server_status(disk_paths=disks)
        yield event.plain_result(format_server_status(info))

    @srv_group.command("logs")
    async def cmd_srv_logs(self, event: AstrMessageEvent, lines: str = "12"):
        if err := self._require_owner_dm(event):
            yield event.plain_result(err)
            return
        n = int(lines) if lines.strip().isdigit() else 12
        report = scan_recent_log_anomalies(str(self.config.get("server_log_path", "")), max_lines=n)
        yield event.plain_result(format_log_anomalies(report))

    # ------------------------------------------------------------------
    # Pillar 2A: Generic Website Probe Commands (`/web`)
    # ------------------------------------------------------------------
    @filter.command_group("web")
    def web_group(self):
        """通用网页可用性、延迟与 TLS 证书巡检"""

    @web_group.command("status")
    async def cmd_web_status(self, event: AstrMessageEvent):
        if err := self._require_read_access(event):
            yield event.plain_result(err)
            return
        urls = self.config.get("monitored_websites") or []
        timeout = int(self.config.get("web_probe_timeout_seconds", 10) or 10)
        results = await probe_websites(urls, timeout_seconds=timeout)
        yield event.plain_result(format_web_probes(results))

    @web_group.command("check")
    async def cmd_web_check(self, event: AstrMessageEvent, url: str = ""):
        if err := self._require_read_access(event):
            yield event.plain_result(err)
            return
        if not url.strip():
            yield event.plain_result("用法：/web check <https://example.com>")
            return
        timeout = int(self.config.get("web_probe_timeout_seconds", 10) or 10)
        try:
            res = await probe_website(url.strip(), timeout_seconds=timeout)
            yield event.plain_result(format_web_probes([res]))
        except ValueError as e:
            yield event.plain_result(f"网址格式无效：{e}")

    # ------------------------------------------------------------------
    # Pillar 2B: Secondary-Admin Site & Cloud Drive Commands
    # ------------------------------------------------------------------
    @filter.command_group("site")
    def site_group(self):
        """站点访问统计与寄语配置（次级管理员桥接）"""

    @site_group.command("stats")
    async def cmd_site_stats(self, event: AstrMessageEvent, days: str = ""):
        if err := self._require_read_access(event):
            yield event.plain_result(err)
            return
        actor = self._sender_id(event)
        try:
            if days.strip().isdigit() and int(days.strip()) > 1:
                pts = await self._site_client().stats_recent(days=int(days.strip()), actor=actor)
                yield event.plain_result(format_recent_stats(pts))
            else:
                stats = await self._site_client().stats_today(actor=actor)
                yield event.plain_result(format_daily_stats(stats))
        except SiteBridgeError as e:
            yield event.plain_result(f"获取站点统计失败：{e.message}")

    @site_group.command("tagline")
    async def cmd_site_tagline(self, event: AstrMessageEvent):
        if err := self._require_owner_dm(event):
            yield event.plain_result(err)
            return
        raw = re.sub(r"^/?site\s+tagline\s*", "", event.message_str.strip(), flags=re.IGNORECASE).strip()
        if not raw:
            yield event.plain_result("用法：/site tagline <新的站点顶部寄语>")
            return
        actor = self._sender_id(event)
        try:
            res = await self._site_client().update_tagline(raw, actor=actor)
            prev = str(res.get("previousTagline") or "")
            if prev:
                self._last_tagline[actor] = prev
            yield event.plain_result(f"已更新站点寄语：{res.get('tagline')}（原寄语：{prev}，发 /site undo 可撤回）")
        except SiteBridgeError as e:
            yield event.plain_result(f"修改寄语失败：{e.message}")

    @site_group.command("undo")
    async def cmd_site_undo(self, event: AstrMessageEvent):
        if err := self._require_owner_dm(event):
            yield event.plain_result(err)
            return
        actor = self._sender_id(event)
        prev = self._last_tagline.get(actor)
        if not prev:
            yield event.plain_result("没有可撤回的上一版寄语记录。")
            return
        try:
            res = await self._site_client().update_tagline(prev, actor=actor)
            self._last_tagline.pop(actor, None)
            yield event.plain_result(f"已还原站点寄语为：{res.get('tagline')}")
        except SiteBridgeError as e:
            yield event.plain_result(f"撤回失败：{e.message}")

    @filter.command_group("blog")
    def blog_group(self):
        """博客草稿与上下线管理"""

    @blog_group.command("list")
    async def cmd_blog_list(self, event: AstrMessageEvent, status: str = ""):
        if err := self._require_owner_dm(event):
            yield event.plain_result(err)
            return
        st = status.strip().upper()
        if st not in ("", "DRAFT", "PUBLISHED", "ARCHIVED"):
            st = ""
        try:
            res = await self._site_client().list_contents(kind="blog", status=st, size=10, actor=self._sender_id(event))
            items = res.get("items") or []
            if not items:
                yield event.plain_result("暂无符合条件的博客文章。")
                return
            lines = [f"博客列表（共 {res.get('total', len(items))} 篇，展示最近 {len(items)} 篇）："]
            for it in items:
                lines.append(f"- #{it.get('id')} [{it.get('status')}] {it.get('title')}")
            yield event.plain_result("\n".join(lines))
        except SiteBridgeError as e:
            yield event.plain_result(f"读取博客列表失败：{e.message}")

    @blog_group.command("draft")
    async def cmd_blog_draft(self, event: AstrMessageEvent):
        if err := self._require_owner_dm(event):
            yield event.plain_result(err)
            return
        body = re.sub(r"^/?blog\s+draft\s*", "", event.message_str.strip(), flags=re.IGNORECASE).strip()
        if not body:
            yield event.plain_result("用法：/blog draft 标题 | 正文内容")
            return
        if "|" in body:
            title, md = [p.strip() for p in body.split("|", 1)]
        else:
            lines = body.splitlines()
            title = lines[0].strip()
            md = "\n".join(lines[1:]).strip() or title
        try:
            created = await self._site_client().create_blog_draft(title=title, markdown=md, actor=self._sender_id(event))
            yield event.plain_result(f"已创建博客草稿 #{created.get('id')}：{created.get('title')}（状态 DRAFT）")
        except SiteBridgeError as e:
            yield event.plain_result(f"创建草稿失败：{e.message}")

    @blog_group.command("publish")
    async def cmd_blog_publish(self, event: AstrMessageEvent, content_id: str = ""):
        if err := self._require_owner_dm(event):
            yield event.plain_result(err)
            return
        if not content_id.strip().isdigit():
            yield event.plain_result("用法：/blog publish <文章ID>")
            return
        cid = int(content_id.strip())
        actor = self._sender_id(event)

        async def _do() -> str:
            res = await self._site_client().set_blog_publish(cid, True, actor=actor)
            return f"已发布文章 #{res.get('id')}：{res.get('title')}"

        yield event.plain_result(self._queue_confirm(actor, f"公开发布博客文章 #{cid}", _do))

    @blog_group.command("unpublish")
    async def cmd_blog_unpublish(self, event: AstrMessageEvent, content_id: str = ""):
        if err := self._require_owner_dm(event):
            yield event.plain_result(err)
            return
        if not content_id.strip().isdigit():
            yield event.plain_result("用法：/blog unpublish <文章ID>")
            return
        cid = int(content_id.strip())
        actor = self._sender_id(event)

        async def _do() -> str:
            res = await self._site_client().set_blog_publish(cid, False, actor=actor)
            return f"已将文章 #{res.get('id')}（{res.get('title')}）退回草稿"

        yield event.plain_result(self._queue_confirm(actor, f"下线博客文章 #{cid} 并退回草稿", _do))

    @filter.command_group("pan")
    def pan_group(self):
        """云盘文件浏览、上传与下载"""

    @pan_group.command("space")
    async def cmd_pan_space(self, event: AstrMessageEvent):
        if err := self._require_owner_dm(event):
            yield event.plain_result(err)
            return
        try:
            yield event.plain_result(format_pan_space(await self._site_client().pan_space(actor=self._sender_id(event))))
        except SiteBridgeError as e:
            yield event.plain_result(f"获取云盘状态失败：{e.message}")

    @pan_group.command("ls")
    async def cmd_pan_ls(self, event: AstrMessageEvent, path: str = "public", provider: str = ""):
        if err := self._require_owner_dm(event):
            yield event.plain_result(err)
            return
        target = path.strip()
        if target in ("local", "onedrive", "google") and not provider:
            provider, target = target, "public"
        if self._is_private_path(target) and not bool(self.config.get("allow_private_pan", False)):
            yield event.plain_result("插件配置已关闭私密目录（private）访问。")
            return
        actor = self._sender_id(event)
        try:
            page = await self._site_client().pan_list(path=target, provider=provider, size=25, actor=actor)
            self._last_pan_listing[actor] = page.get("items") or []
            self._last_pan_provider[actor] = str(page.get("provider") or provider)
            yield event.plain_result(format_pan_list(page))
        except SiteBridgeError as e:
            yield event.plain_result(f"读取云盘目录失败：{e.message}")

    @pan_group.command("up")
    async def cmd_pan_up(self, event: AstrMessageEvent, directory: str = "public", provider: str = ""):
        if err := self._require_owner_dm(event):
            yield event.plain_result(err)
            return
        target_dir = directory.strip() or "public"
        if target_dir in ("local", "onedrive", "google") and not provider:
            provider, target_dir = target_dir, "public"
        if self._is_private_path(target_dir) and not bool(self.config.get("allow_private_pan", False)):
            yield event.plain_result("插件配置已关闭私密目录（private）上传。")
            return
        attachment = self._extract_attachment(event)
        if not attachment:
            yield event.plain_result("未检测到文件附件：请携带文件/图片或引用含文件的消息后发送 /pan up。")
            return
        src_url, filename = attachment
        max_bytes = max(1, int(self.config.get("max_upload_mb", 50) or 50)) * 1024 * 1024
        actor = self._sender_id(event)

        async def _execute_upload() -> str:
            raw_bytes = await self._fetch_attachment_bytes(src_url, max_bytes=max_bytes)
            res = await self._site_client().upload_file_bytes(
                directory=target_dir,
                filename=filename,
                data=raw_bytes,
                actor=actor,
                provider=provider or None,
                auto_rename=True,
            )
            return f"上传成功：{res.get('path')}（{format_bytes(res.get('size'))}）"

        if self._is_private_path(target_dir):
            yield event.plain_result(self._queue_confirm(actor, f"上传「{filename}」到私密目录 {target_dir}", _execute_upload))
            return
        try:
            yield event.plain_result(await _execute_upload())
        except SiteBridgeError as e:
            yield event.plain_result(f"上传失败：{e.message}")

    @pan_group.command("get")
    async def cmd_pan_get(self, event: AstrMessageEvent, target: str = "", provider: str = ""):
        if err := self._require_owner_dm(event):
            yield event.plain_result(err)
            return
        if not target.strip():
            yield event.plain_result("用法：/pan get <文件路径、关键词或 /pan ls 序号>")
            return
        actor = self._sender_id(event)
        try:
            remote_path, resolved_provider, meta = await self._resolve_pan_path_smart(actor, target, provider)
        except SiteBridgeError as e:
            yield event.plain_result(f"查找文件失败：{e.message}")
            return
        if not remote_path or meta is None:
            yield event.plain_result(f"未找到与「{target}」匹配的文件。")
            return
        if self._is_private_path(remote_path) and not bool(self.config.get("allow_private_pan", False)):
            yield event.plain_result("插件配置已关闭私密目录（private）下载。")
            return
        if self._is_private_path(remote_path):
            async def _confirmed_private() -> str:
                temp = await self._site_client().pan_temp_link(remote_path, provider=resolved_provider, ttl_seconds=600, actor=actor)
                return self._format_temp_download_hint(temp)

            yield event.plain_result(self._queue_confirm(actor, f"从私密目录签发「{remote_path}」的临时提取口令", _confirmed_private))
            return
        try:
            sent_directly, msg = await self._deliver_pan_file(event, actor, remote_path, resolved_provider, meta)
            if not sent_directly:
                yield event.plain_result(msg)
        except SiteBridgeError as e:
            yield event.plain_result(f"下载失败：{e.message}")

    # ------------------------------------------------------------------
    # Pillar 3: Unified IoT API Commands (`/iot`)
    # ------------------------------------------------------------------
    @filter.command_group("iot")
    def iot_group(self):
        """物联网设备遥测、控制、场景联动与告警"""

    @iot_group.command("status")
    async def cmd_iot_status(self, event: AstrMessageEvent):
        if err := self._require_read_access(event):
            yield event.plain_result(err)
            return
        try:
            h = await self._iot_client().health(actor=self._sender_id(event))
            yield event.plain_result(
                f"物联网网关在线 [{h.get('driver', 'standard')}]（版本 {h.get('version', '-')}）\n"
                f"- 设备在线：{h.get('onlineDevices', '?')} / {h.get('totalDevices', '?')}"
            )
        except IoTApiError as e:
            yield event.plain_result(f"查询物联网网关失败：{e.message}")

    @iot_group.command("ls")
    async def cmd_iot_ls(self, event: AstrMessageEvent, room: str = "", device_type: str = ""):
        if err := self._require_read_access(event):
            yield event.plain_result(err)
            return
        try:
            devices = await self._iot_client().list_devices(room=room, device_type=device_type, actor=self._sender_id(event))
            yield event.plain_result(format_iot_devices(devices))
        except IoTApiError as e:
            yield event.plain_result(f"获取设备列表失败：{e.message}")

    @iot_group.command("get")
    async def cmd_iot_get(self, event: AstrMessageEvent, target: str = ""):
        if err := self._require_read_access(event):
            yield event.plain_result(err)
            return
        if not target.strip():
            yield event.plain_result("用法：/iot get <设备ID或名称关键词>")
            return
        try:
            dev = await self._iot_client().resolve_device(target.strip(), actor=self._sender_id(event))
            if not dev:
                yield event.plain_result(f"未找到与「{target}」匹配的物联网设备。")
                return
            yield event.plain_result(format_iot_device_detail(dev))
        except IoTApiError as e:
            yield event.plain_result(f"读取设备状态失败：{e.message}")

    @iot_group.command("set")
    async def cmd_iot_set(self, event: AstrMessageEvent):
        if err := self._require_owner_dm(event):
            yield event.plain_result(err)
            return
        raw = re.sub(r"^/?iot\s+set\s*", "", event.message_str.strip(), flags=re.IGNORECASE).strip()
        parts = raw.split()
        if len(parts) < 2:
            yield event.plain_result("用法：/iot set <设备ID或名称> <动作> [key=value ...]\n例如：/iot set 书桌台灯 turn_on brightness=80")
            return
        target, action = parts[0], parts[1]
        params = self._parse_kv_params(parts[2:])
        actor = self._sender_id(event)
        try:
            client = self._iot_client()
            dev = await client.resolve_device(target, actor=actor)
            if not dev:
                yield event.plain_result(f"未找到与「{target}」匹配的物联网设备。")
                return
            dev_id = str(dev.get("id"))
            dev_name = str(dev.get("name") or dev_id)

            async def _do() -> str:
                res = await client.send_command(dev_id, action, params=params, actor=actor)
                msg = res.get("message") or "执行完成"
                return f"设备「{dev_name}」已执行 {action}：{msg}"

            if self._is_dangerous_iot(dev, action):
                yield event.plain_result(self._queue_confirm(actor, f"向高危设备「{dev_name}」下发动作 {action}", _do))
                return
            yield event.plain_result(await _do())
        except IoTApiError as e:
            yield event.plain_result(f"控制设备失败：{e.message}")

    @iot_group.command("scenes")
    async def cmd_iot_scenes(self, event: AstrMessageEvent):
        if err := self._require_read_access(event):
            yield event.plain_result(err)
            return
        try:
            scenes = await self._iot_client().list_scenes(actor=self._sender_id(event))
            yield event.plain_result(format_iot_scenes(scenes))
        except IoTApiError as e:
            yield event.plain_result(f"获取场景列表失败：{e.message}")

    @iot_group.command("scene")
    async def cmd_iot_scene_trigger(self, event: AstrMessageEvent, target: str = ""):
        if err := self._require_owner_dm(event):
            yield event.plain_result(err)
            return
        if not target.strip():
            yield event.plain_result("用法：/iot scene <场景ID或名称>")
            return
        actor = self._sender_id(event)
        try:
            client = self._iot_client()
            sc = await client.resolve_scene(target.strip(), actor=actor)
            if not sc:
                yield event.plain_result(f"未找到与「{target}」匹配的联动场景。")
                return
            res = await client.trigger_scene(str(sc.get("id")), actor=actor)
            yield event.plain_result(f"已触发场景「{sc.get('name')}」：{res.get('message', '完成')}")
        except IoTApiError as e:
            yield event.plain_result(f"触发场景失败：{e.message}")

    @iot_group.command("alerts")
    async def cmd_iot_alerts(self, event: AstrMessageEvent):
        if err := self._require_read_access(event):
            yield event.plain_result(err)
            return
        try:
            alerts = await self._iot_client().list_alerts(limit=15, actor=self._sender_id(event))
            yield event.plain_result(format_iot_alerts(alerts))
        except IoTApiError as e:
            yield event.plain_result(f"获取设备告警失败：{e.message}")

    # ------------------------------------------------------------------
    # Natural-Language LLM Tools (Server + Web + Pan + IoT + Unified Brief)
    # ------------------------------------------------------------------
    @filter.llm_tool(name="hub_daily_brief")
    async def tool_daily_brief(self, event: AstrMessageEvent, days: int = 1) -> str:
        """一键汇总服务器运行状态、网页巡检/今日访问量以及物联网设备在线与告警概览。非常适合每日定时汇报或主人询问整体运行情况。

        Args:
            days(number): 网站统计天数，1 为今日简报，2-14 为近 N 日趋势。
        """
        if not bool(self.config.get("enable_llm_tools", True)):
            return "Ops & IoT Hub LLM 工具已禁用。"
        if err := self._require_read_access(event):
            return err
        actor = self._sender_id(event) or "cron"
        sections: list[str] = []

        srv = await collect_server_status(disk_paths=self.config.get("server_disk_paths") or ["/"])
        sections.append(format_server_status(srv))

        urls = self.config.get("monitored_websites") or []
        if urls:
            probes = await probe_websites(urls, timeout_seconds=int(self.config.get("web_probe_timeout_seconds", 10) or 10))
            sections.append(format_web_probes(probes))

        sc = self._site_client()
        if sc.configured():
            try:
                if int(days or 1) > 1:
                    sections.append(format_recent_stats(await sc.stats_recent(days=min(14, int(days)), actor=actor)))
                else:
                    sections.append(format_daily_stats(await sc.stats_today(actor=actor)))
            except SiteBridgeError as e:
                sections.append(f"站点桥接统计暂不可用：{e.message}")

        ic = self._iot_client()
        if ic.configured():
            try:
                h = await ic.health(actor=actor)
                alerts = await ic.list_alerts(limit=5, actor=actor)
                iot_line = f"物联网概览：在线 {h.get('onlineDevices', '?')}/{h.get('totalDevices', '?')} · 告警 {len(alerts)} 条"
                if alerts:
                    iot_line += "\n" + format_iot_alerts(alerts)
                sections.append(iot_line)
            except IoTApiError as e:
                sections.append(f"物联网网关暂不可用：{e.message}")

        return "\n\n".join(sections)

    @filter.llm_tool(name="hub_server_status")
    async def tool_server_status(self, event: AstrMessageEvent, include_logs: bool = False) -> str:
        """读取服务器 CPU、负载、内存可用量、磁盘占用、主机与 AstrBot 进程运行时长；可选扫描近期日志中的 ERROR/OOM/卡顿异常。

        Args:
            include_logs(boolean): 是否同时检查近期日志中的异常记录，默认 false。
        """
        if not bool(self.config.get("enable_llm_tools", True)):
            return "Ops & IoT Hub LLM 工具已禁用。"
        if err := self._require_read_access(event):
            return err
        srv = await collect_server_status(disk_paths=self.config.get("server_disk_paths") or ["/"])
        text = format_server_status(srv)
        if include_logs and not self._is_group(event):
            logs = scan_recent_log_anomalies(str(self.config.get("server_log_path", "")), max_lines=8)
            text += "\n\n" + format_log_anomalies(logs)
        return text

    @filter.llm_tool(name="hub_web_status")
    async def tool_web_status(self, event: AstrMessageEvent, url: str = "") -> str:
        """探测指定网址或已配置监控网址列表的 HTTP 状态码、响应延迟与 HTTPS 证书剩余有效天数。

        Args:
            url(string): 可选，指定单个要检测的网址；留空则巡检配置中的 monitored_websites 列表。
        """
        if not bool(self.config.get("enable_llm_tools", True)):
            return "Ops & IoT Hub LLM 工具已禁用。"
        if err := self._require_read_access(event):
            return err
        timeout = int(self.config.get("web_probe_timeout_seconds", 10) or 10)
        if url and url.strip():
            try:
                return format_web_probes([await probe_website(url.strip(), timeout_seconds=timeout)])
            except ValueError as e:
                return f"网址无效：{e}"
        urls = self.config.get("monitored_websites") or []
        return format_web_probes(await probe_websites(urls, timeout_seconds=timeout))

    @filter.llm_tool(name="hub_site_traffic")
    async def tool_site_traffic(self, event: AstrMessageEvent, days: int = 1) -> str:
        """通过站点桥接获取今日网站有效访问量（PV/UV、同比变化、热门路径、状态码、扫描探测过滤与云盘收发次数）或近 N 天趋势。

        Args:
            days(number): 1 为今日详细简报，2-14 为近 N 天每日趋势。
        """
        if not bool(self.config.get("enable_llm_tools", True)):
            return "Ops & IoT Hub LLM 工具已禁用。"
        if err := self._require_read_access(event):
            return err
        actor = self._sender_id(event) or "cron"
        try:
            d = int(days or 1)
            if d > 1:
                return format_recent_stats(await self._site_client().stats_recent(days=min(14, d), actor=actor))
            return format_daily_stats(await self._site_client().stats_today(actor=actor))
        except SiteBridgeError as e:
            return f"获取网站访问量失败：{e.message}"

    @filter.llm_tool(name="hub_pan_space")
    async def tool_pan_space(self, event: AstrMessageEvent) -> str:
        """查询服务器云盘默认存储源、可用存储列表与剩余空间。仅限主人私聊。"""
        if not bool(self.config.get("enable_llm_tools", True)):
            return "Ops & IoT Hub LLM 工具已禁用。"
        if err := self._require_owner_dm(event):
            return err
        try:
            return format_pan_space(await self._site_client().pan_space(actor=self._sender_id(event)))
        except SiteBridgeError as e:
            return f"获取云盘空间失败：{e.message}"

    @filter.llm_tool(name="hub_pan_list")
    async def tool_pan_list(self, event: AstrMessageEvent, path: str = "public", provider: str = "") -> str:
        """列出服务器云盘某个目录里的文件和子目录。仅用于列目录；读取文本内容请调用 hub_pan_read_file，发送文件给主人请调用 hub_pan_send_file。仅限主人私聊。

        Args:
            path(string): 目录路径，例如 public、public/subdir 或 private。
            provider(string): 可选存储源（local/onedrive），留空使用默认。
        """
        if not bool(self.config.get("enable_llm_tools", True)):
            return "Ops & IoT Hub LLM 工具已禁用。"
        if err := self._require_owner_dm(event):
            return err
        if self._is_private_path(path) and not bool(self.config.get("allow_private_pan", False)):
            return "插件已关闭私密目录访问。"
        actor = self._sender_id(event)
        try:
            page = await self._site_client().pan_list(path=path, provider=provider, size=25, actor=actor)
            self._last_pan_listing[actor] = page.get("items") or []
            self._last_pan_provider[actor] = str(page.get("provider") or provider)
            return format_pan_list(page)
        except SiteBridgeError as e:
            return f"读取云盘目录失败：{e.message}"

    @filter.llm_tool(name="hub_pan_read_file")
    async def tool_pan_read_file(self, event: AstrMessageEvent, target: str, provider: str = "", max_chars: int = 6000) -> str:
        """读取服务器云盘中文本类文件（.txt/.md/.json/.yaml/.log/代码等）的内容。支持路径、序号或文件名关键词模糊匹配。仅限主人私聊。

        Args:
            target(string): 文件路径、最近列目录序号或文件名关键词。
            provider(string): 可选存储源。
            max_chars(number): 返回的最大字符数，默认 6000。
        """
        if not bool(self.config.get("enable_llm_tools", True)):
            return "Ops & IoT Hub LLM 工具已禁用。"
        if err := self._require_owner_dm(event):
            return err
        actor = self._sender_id(event)
        try:
            remote_path, resolved_provider, meta = await self._resolve_pan_path_smart(actor, target, provider)
            if not remote_path or meta is None:
                return f"未找到与「{target}」匹配的云盘文件。"
            if self._is_private_path(remote_path) and not bool(self.config.get("allow_private_pan", False)):
                return "插件已关闭私密目录访问。"
            if meta.get("directory"):
                return f"「{remote_path}」是目录，请调用 hub_pan_list。"
            fname = str(meta.get("name") or Path(remote_path).name)
            suffix = Path(fname).suffix.lower()
            size = int(meta.get("size") or 0)
            if suffix and suffix not in TEXT_READ_EXTENSIONS:
                return f"文件「{fname}」不是纯文本文件，请调用 hub_pan_send_file 直接发送给主人。"
            raw, trunc_bytes = await self._site_client().download_bytes(remote_path, actor=actor, provider=resolved_provider or None)
            if b"\x00" in raw[:4096]:
                return f"文件「{fname}」包含二进制内容，请调用 hub_pan_send_file 直接发送给主人。"
            text = None
            for enc in ("utf-8-sig", "utf-8", "gb18030"):
                try:
                    text = raw.decode(enc)
                    break
                except UnicodeDecodeError:
                    continue
            if text is None:
                text = raw.decode("utf-8", errors="replace")
            limit_chars = max(200, min(12000, int(max_chars or 6000)))
            tail = "\n...(已截断，可调用 hub_pan_send_file 发送完整文件)" if (trunc_bytes or len(text) > limit_chars) else ""
            return f"文件：{remote_path}（{format_bytes(size)}）\n---\n{text[:limit_chars]}{tail}"
        except SiteBridgeError as e:
            return f"读取文件失败：{e.message}"

    @filter.llm_tool(name="hub_pan_send_file")
    async def tool_pan_send_file(self, event: AstrMessageEvent, target: str, provider: str = "") -> str:
        """从服务器云盘下载指定文件并直接发送给主人（<=20MB 直传，超限自动签发 10 分钟提取路径）。支持路径、序号或文件名关键词。仅限主人私聊。

        Args:
            target(string): 文件路径、目录序号或文件名关键词。
            provider(string): 可选存储源。
        """
        if not bool(self.config.get("enable_llm_tools", True)):
            return "Ops & IoT Hub LLM 工具已禁用。"
        if err := self._require_owner_dm(event):
            return err
        actor = self._sender_id(event)
        try:
            remote_path, resolved_provider, meta = await self._resolve_pan_path_smart(actor, target, provider)
            if not remote_path or meta is None:
                return f"未找到与「{target}」匹配的云盘文件。"
            if self._is_private_path(remote_path) and not bool(self.config.get("allow_private_pan", False)):
                return "插件已关闭私密目录访问。"
            if self._is_private_path(remote_path):
                async def _confirmed_private() -> str:
                    temp = await self._site_client().pan_temp_link(remote_path, provider=resolved_provider, ttl_seconds=600, actor=actor)
                    return self._format_temp_download_hint(temp)

                return self._queue_confirm(actor, f"从私密目录签发「{remote_path}」的临时提取口令", _confirmed_private)
            _, msg = await self._deliver_pan_file(event, actor, remote_path, resolved_provider, meta)
            return msg
        except SiteBridgeError as e:
            return f"发送云盘文件失败：{e.message}"

    @filter.llm_tool(name="hub_pan_upload_file")
    async def tool_pan_upload_file(self, event: AstrMessageEvent, directory: str = "public", provider: str = "") -> str:
        """把主人当前消息附带（或引用）的文件或图片保存到服务器云盘指定目录。仅限主人私聊。

        Args:
            directory(string): 目标目录路径，默认 public。
            provider(string): 可选存储源。
        """
        if not bool(self.config.get("enable_llm_tools", True)):
            return "Ops & IoT Hub LLM 工具已禁用。"
        if err := self._require_owner_dm(event):
            return err
        target_dir = (directory or "public").strip() or "public"
        if self._is_private_path(target_dir) and not bool(self.config.get("allow_private_pan", False)):
            return "插件已关闭私密目录上传。"
        attachment = self._extract_attachment(event)
        if not attachment:
            return "当前消息未携带或引用任何文件/图片附件。"
        src_url, filename = attachment
        max_bytes = max(1, int(self.config.get("max_upload_mb", 50) or 50)) * 1024 * 1024
        actor = self._sender_id(event)

        async def _execute_upload() -> str:
            raw = await self._fetch_attachment_bytes(src_url, max_bytes=max_bytes)
            res = await self._site_client().upload_file_bytes(
                directory=target_dir, filename=filename, data=raw, actor=actor, provider=provider or None
            )
            return f"已上传「{filename}」至 {res.get('path')}（{format_bytes(res.get('size'))}）。"

        if self._is_private_path(target_dir):
            return self._queue_confirm(actor, f"上传「{filename}」到私密目录 {target_dir}", _execute_upload)
        try:
            return await _execute_upload()
        except SiteBridgeError as e:
            return f"上传失败：{e.message}"

    @filter.llm_tool(name="hub_iot_list_devices")
    async def tool_iot_list_devices(self, event: AstrMessageEvent, room: str = "", device_type: str = "") -> str:
        """列出已接入物联网网关（或 Home Assistant）的设备列表、在线状态、开关状态与传感器遥测数据。

        Args:
            room(string): 可选，按房间筛选（如 bedroom、客厅）。
            device_type(string): 可选，按设备类型筛选（sensor/switch/light/climate/lock/custom）。
        """
        if not bool(self.config.get("enable_llm_tools", True)):
            return "Ops & IoT Hub LLM 工具已禁用。"
        if err := self._require_read_access(event):
            return err
        try:
            devices = await self._iot_client().list_devices(room=room, device_type=device_type, actor=self._sender_id(event))
            return format_iot_devices(devices)
        except IoTApiError as e:
            return f"获取物联网设备列表失败：{e.message}"

    @filter.llm_tool(name="hub_iot_get_device")
    async def tool_iot_get_device(self, event: AstrMessageEvent, target: str) -> str:
        """查询单个物联网设备的详细状态、传感器遥测读数（温湿度/功耗/电量/RSSI等）与支持动作。支持设备 ID 或名称模糊匹配。

        Args:
            target(string): 设备 ID 或名称关键词（如 esp32-desk-01 或 书桌台灯）。
        """
        if not bool(self.config.get("enable_llm_tools", True)):
            return "Ops & IoT Hub LLM 工具已禁用。"
        if err := self._require_read_access(event):
            return err
        try:
            dev = await self._iot_client().resolve_device(target, actor=self._sender_id(event))
            if not dev:
                return f"未找到与「{target}」匹配的物联网设备。"
            return format_iot_device_detail(dev)
        except IoTApiError as e:
            return f"查询设备状态失败：{e.message}"

    @filter.llm_tool(name="hub_iot_control_device")
    async def tool_iot_control_device(
        self,
        event: AstrMessageEvent,
        target: str,
        action: str,
        params_json: str = "{}",
    ) -> str:
        """向指定物联网设备下发控制指令（如 turn_on、turn_off、toggle、set_brightness、set_temperature 等）。高危设备或危险动作会自动触发 30 秒确认码门禁。仅限主人私聊。

        Args:
            target(string): 设备 ID 或名称关键词。
            action(string): 要执行的动作名称，如 turn_on、turn_off、toggle、set。
            params_json(string): 可选 JSON 参数对象字符串，如 '{"brightness": 80}'。
        """
        if not bool(self.config.get("enable_llm_tools", True)):
            return "Ops & IoT Hub LLM 工具已禁用。"
        if err := self._require_owner_dm(event):
            return err
        params: dict[str, Any] = {}
        if params_json and str(params_json).strip():
            try:
                parsed = json.loads(params_json) if isinstance(params_json, str) else params_json
                if isinstance(parsed, dict):
                    params = parsed
            except json.JSONDecodeError:
                return "params_json 不是合法的 JSON 对象，请修正后重试。"
        actor = self._sender_id(event)
        try:
            client = self._iot_client()
            dev = await client.resolve_device(target, actor=actor)
            if not dev:
                return f"未找到与「{target}」匹配的物联网设备。"
            dev_id = str(dev.get("id"))
            dev_name = str(dev.get("name") or dev_id)

            async def _do() -> str:
                res = await client.send_command(dev_id, action, params=params, actor=actor)
                return f"已控制「{dev_name}」（{action}）：{res.get('message', '执行成功')}"

            if self._is_dangerous_iot(dev, action):
                return self._queue_confirm(actor, f"向高危设备「{dev_name}」下发动作 {action}", _do)
            return await _do()
        except IoTApiError as e:
            return f"控制物联网设备失败：{e.message}"

    @filter.llm_tool(name="hub_iot_trigger_scene")
    async def tool_iot_trigger_scene(self, event: AstrMessageEvent, target: str) -> str:
        """触发物联网联动场景（支持场景 ID 或中文/英文名称模糊匹配，如 睡眠模式、work_desk）。仅限主人私聊。

        Args:
            target(string): 场景 ID 或名称关键词。
        """
        if not bool(self.config.get("enable_llm_tools", True)):
            return "Ops & IoT Hub LLM 工具已禁用。"
        if err := self._require_owner_dm(event):
            return err
        actor = self._sender_id(event)
        try:
            client = self._iot_client()
            sc = await client.resolve_scene(target, actor=actor)
            if not sc:
                return f"未找到与「{target}」匹配的联动场景。"
            res = await client.trigger_scene(str(sc.get("id")), actor=actor)
            return f"已触发场景「{sc.get('name')}」：{res.get('message', '执行成功')}"
        except IoTApiError as e:
            return f"触发场景失败：{e.message}"

    @filter.llm_tool(name="hub_iot_alerts")
    async def tool_iot_alerts(self, event: AstrMessageEvent, limit: int = 10) -> str:
        """查询物联网网关的最近设备异常与告警记录（设备离线、温度越限、传感器异常等）。

        Args:
            limit(number): 最多返回的告警条数，默认 10。
        """
        if not bool(self.config.get("enable_llm_tools", True)):
            return "Ops & IoT Hub LLM 工具已禁用。"
        if err := self._require_read_access(event):
            return err
        try:
            alerts = await self._iot_client().list_alerts(limit=max(1, min(30, int(limit or 10))), actor=self._sender_id(event))
            return format_iot_alerts(alerts)
        except IoTApiError as e:
            return f"读取物联网告警失败：{e.message}"
