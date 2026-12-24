"""Compact, readable text formatters for Server, Web, Cloud Drive, and IoT responses."""

from __future__ import annotations

from typing import Any


def format_bytes(size: int | float | None) -> str:
    if size is None or size < 0:
        return "-"
    units = ["B", "KB", "MB", "GB", "TB"]
    value = float(size)
    for unit in units:
        if value < 1024.0 or unit == units[-1]:
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{size} B"


def format_duration(seconds: float | int | None) -> str:
    if seconds is None or seconds < 0:
        return "-"
    sec = int(seconds)
    days, rem = divmod(sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days > 0:
        return f"{days}天 {hours}小时 {mins}分"
    if hours > 0:
        return f"{hours}小时 {mins}分"
    if mins > 0:
        return f"{mins}分 {secs}秒"
    return f"{secs}秒"


# ------------------------------------------------------------------
# Server Status Formatters
# ------------------------------------------------------------------
def format_server_status(info: dict[str, Any]) -> str:
    env_tag = "Docker" if info.get("inDocker") else "Host"
    lines = [f"服务器状态 · {info.get('hostname', '-')}（{env_tag} / {info.get('cpuCores', '?')}核）"]

    load = info.get("loadAverage")
    cpu = info.get("cpuPercent")
    load_str = f"{load[0]:.2f} / {load[1]:.2f} / {load[2]:.2f}" if isinstance(load, (list, tuple)) and len(load) >= 3 else "-"
    cpu_str = f"{cpu:.1f}%" if isinstance(cpu, (int, float)) else "-"
    lines.append(f"- CPU / 负载：{cpu_str} · Load {load_str}")

    mem = info.get("memory")
    if isinstance(mem, dict) and mem.get("totalBytes"):
        lines.append(
            f"- 内存：可用 {format_bytes(mem.get('availableBytes'))} / 总计 {format_bytes(mem.get('totalBytes'))}"
            f"（已用 {mem.get('usedPercent', 0)}%）"
        )

    for disk in (info.get("disks") or [])[:4]:
        lines.append(
            f"- 磁盘 [{disk.get('path')}]：可用 {format_bytes(disk.get('freeBytes'))} / "
            f"{format_bytes(disk.get('totalBytes'))}（已用 {disk.get('usedPercent', 0)}%）"
        )

    host_up = format_duration(info.get("hostUptimeSeconds"))
    proc_up = format_duration(info.get("processUptimeSeconds"))
    rss = format_bytes(info.get("processRssBytes"))
    lines.append(f"- 运行时长：主机 {host_up} · AstrBot 进程 {proc_up}（RSS {rss}）")
    return "\n".join(lines)


def format_log_anomalies(report: dict[str, Any]) -> str:
    if not report.get("found"):
        err = f"（{report.get('error')}）" if report.get("error") else ""
        return f"未找到可读取的日志文件{err}，可在插件配置中设置 server_log_path。"
    anomalies = report.get("anomalies") or []
    if not anomalies:
        return f"日志健康：{report.get('path')} 最近扫描 {report.get('totalScanned', 0)} 行，未发现 ERROR/OOM/卡顿记录。"
    lines = [
        f"最近日志异常（{report.get('path')}，共命中 {report.get('anomalyCount', len(anomalies))} 条，展示末尾 {len(anomalies)} 条）："
    ]
    for ln in anomalies:
        lines.append(f"- {ln}")
    return "\n".join(lines)


# ------------------------------------------------------------------
# Website Probe & Analytics Formatters
# ------------------------------------------------------------------
def format_web_probes(results: list[dict[str, Any]]) -> str:
    if not results:
        return "尚未配置需要巡检的网址（monitored_websites），可使用 /web check <URL> 临时探测。"
    lines = [f"网页可用性巡检（共 {len(results)} 个站点）："]
    for item in results:
        icon = "在线" if item.get("ok") else "异常"
        status = item.get("status") if item.get("status") is not None else "ERR"
        lat = f"{item.get('latencyMs')}ms" if item.get("latencyMs") is not None else "-"
        tls = ""
        if item.get("tlsDaysLeft") is not None:
            days = int(item["tlsDaysLeft"])
            warn = "!" if days <= 14 else ""
            tls = f" · 证书剩余 {days}天{warn}"
        title = f" · {item['title']}" if item.get("title") else ""
        err = f" · 错误：{item['error']}" if item.get("error") else ""
        lines.append(f"- [{icon}] {item.get('url')} -> HTTP {status} ({lat}){tls}{title}{err}")
    return "\n".join(lines)


def format_daily_stats(stats: dict[str, Any]) -> str:
    date = stats.get("date", "今日")
    pv = int(stats.get("pv", 0))
    uv = int(stats.get("uv", 0))
    y_pv = int(stats.get("yesterdayPv", 0))
    y_uv = int(stats.get("yesterdayUv", 0))
    delta = stats.get("pvDeltaPercent")
    delta_str = ""
    if isinstance(delta, (int, float)):
        sign = "+" if delta >= 0 else ""
        delta_str = f"（较昨日 {sign}{int(delta)}%）"

    sec = stats.get("sections") or {}
    lines = [
        f"网页访问简报 · {date}",
        f"- 有效访问：PV {pv} / UV {uv}{delta_str}（昨日 PV {y_pv} / UV {y_uv}）",
        f"- 板块分布：主站 {int(sec.get('site', 0))} · 网盘 {int(sec.get('pan', 0))} · 放映 {int(sec.get('presentation', 0))}",
        f"- 云盘收发：上传 {int(stats.get('panUploadsToday', 0))} 次 · 下载 {int(stats.get('panDownloadsToday', 0))} 次",
    ]
    top = stats.get("topPaths") or []
    if top:
        top_text = "、".join(f"{item.get('path')}({item.get('count')})" for item in top[:4])
        lines.append(f"- 热门路径：{top_text}")
    lines.append(
        f"- 状态与防护：4xx={int(stats.get('status4xx', 0))} / 5xx={int(stats.get('status5xx', 0))}"
        f" · 已过滤扫描探测 {int(stats.get('filteredScanners', 0))} 次"
    )
    return "\n".join(lines)


def format_recent_stats(points: list[dict[str, Any]]) -> str:
    if not points:
        return "暂无近期访问记录。"
    lines = [f"近 {len(points)} 日网页访问趋势："]
    for pt in points:
        err = f" · 5xx={pt.get('status5xx')}" if pt.get("status5xx") else ""
        lines.append(f"- {pt.get('date')}：PV {pt.get('pv', 0)} / UV {pt.get('uv', 0)}{err}")
    return "\n".join(lines)


# ------------------------------------------------------------------
# Cloud Drive Formatters
# ------------------------------------------------------------------
def format_pan_list(page: dict[str, Any]) -> str:
    provider = page.get("provider", "default")
    path = page.get("path") or "/"
    items = page.get("items") or []
    total = int(page.get("total", len(items)))
    lines = [f"云盘目录 [{provider}] {path}（共 {total} 项）"]
    if not items:
        lines.append("（空目录）")
        return "\n".join(lines)
    for idx, item in enumerate(items, 1):
        icon = "[目录]" if item.get("directory") else format_bytes(item.get("size"))
        lock = " [加密]" if item.get("keyConfigured") else ""
        lines.append(f"{idx}. {item.get('name')}  ({icon}){lock}")
    lines.append("提示：可直接自然语言让我读/发文件，或使用 /pan get <序号>。")
    return "\n".join(lines)


def format_pan_space(space: dict[str, Any]) -> str:
    default_p = space.get("defaultProvider", "-")
    raw_providers = space.get("providers") or []
    enabled_names = [
        str(p.get("id") or p.get("key") or p.get("label") or "").strip()
        for p in raw_providers
        if p.get("configured", True)
    ]
    providers = ", ".join(n for n in enabled_names if n) or "-"
    lines = [
        f"云盘状态：默认存储 {default_p}（可用：{providers}）",
        f"- 单文件上传上限：{format_bytes(space.get('maxUploadBytes'))}",
    ]
    local = space.get("localStorage")
    if isinstance(local, dict):
        used = local.get("usedBytes") if local.get("usedBytes") is not None else local.get("used")
        limit = local.get("capacityBytes")
        if limit is None:
            limit = local.get("limitBytes") if local.get("limitBytes") is not None else local.get("quotaBytes")
        if limit is None:
            limit = local.get("limit")
        avail = local.get("availableBytes") if local.get("availableBytes") is not None else local.get("available")
        lines.append(f"- 本地空间：已用 {format_bytes(used)} / 上限 {format_bytes(limit)}（剩余 {format_bytes(avail)}）")
    elif space.get("localStorageUnavailable"):
        lines.append("- 本地空间：暂不可读取")
    return "\n".join(lines)


# ------------------------------------------------------------------
# IoT Formatters
# ------------------------------------------------------------------
def _format_telemetry_inline(telemetry: dict[str, Any] | None) -> str:
    if not isinstance(telemetry, dict) or not telemetry:
        return ""
    parts: list[str] = []
    for key, val in list(telemetry.items())[:4]:
        if isinstance(val, dict):
            v = val.get("value", "")
            u = val.get("unit", "")
            parts.append(f"{key}={v}{u}")
        else:
            parts.append(f"{key}={val}")
    return " · ".join(parts)


def format_iot_devices(devices: list[dict[str, Any]]) -> str:
    if not devices:
        return "物联网网关当前没有匹配的设备。"
    online_n = sum(1 for d in devices if d.get("online"))
    lines = [f"物联网设备列表（在线 {online_n}/{len(devices)}）："]
    for idx, d in enumerate(devices[:30], 1):
        st = "在线" if d.get("online") else "离线"
        room = f"[{d['room']}] " if d.get("room") else ""
        state_obj = d.get("state") or {}
        state_str = ", ".join(f"{k}:{v}" for k, v in list(state_obj.items())[:2]) if isinstance(state_obj, dict) else str(state_obj)
        tele_str = _format_telemetry_inline(d.get("telemetry"))
        extra = " | ".join(x for x in (state_str, tele_str) if x)
        danger = " [高危]" if d.get("dangerous") else ""
        lines.append(f"{idx}. {room}{d.get('name')} ({d.get('id')}) [{st}]{danger}" + (f" -> {extra}" if extra else ""))
    return "\n".join(lines)


def format_iot_device_detail(d: dict[str, Any]) -> str:
    st = "在线" if d.get("online") else "离线"
    lines = [
        f"设备详情：{d.get('name')}（ID: {d.get('id')}）",
        f"- 类型：{d.get('type', '-')} · 房间：{d.get('room') or '-'} · 状态：{st}" + ("（高危设备，控制需二次确认）" if d.get("dangerous") else ""),
    ]
    if d.get("lastSeen"):
        lines.append(f"- 最近心跳：{d.get('lastSeen')}")
    state_obj = d.get("state")
    if isinstance(state_obj, dict) and state_obj:
        lines.append("- 当前状态：" + "，".join(f"{k}={v}" for k, v in state_obj.items()))
    tele_str = _format_telemetry_inline(d.get("telemetry"))
    if tele_str:
        lines.append(f"- 传感器遥测：{tele_str}")
    caps = d.get("capabilities") or []
    if caps:
        lines.append(f"- 支持动作：{', '.join(str(c) for c in caps)}")
    return "\n".join(lines)


def format_iot_scenes(scenes: list[dict[str, Any]]) -> str:
    if not scenes:
        return "暂无可用的物联网联动场景。"
    lines = [f"物联网联动场景（共 {len(scenes)} 个）："]
    for idx, sc in enumerate(scenes[:20], 1):
        desc = f" — {sc.get('description')}" if sc.get("description") else ""
        lines.append(f"{idx}. {sc.get('name')} ({sc.get('id')}){desc}")
    return "\n".join(lines)


def format_iot_alerts(alerts: list[dict[str, Any]]) -> str:
    if not alerts:
        return "物联网告警：当前无异常告警。"
    lines = [f"物联网告警（共 {len(alerts)} 条）："]
    for al in alerts[:15]:
        sev = str(al.get("severity") or "info").upper()
        dev = al.get("deviceName") or al.get("deviceId") or "-"
        ts = f" ({al.get('timestamp')})" if al.get("timestamp") else ""
        lines.append(f"- [{sev}] {dev}：{al.get('message')}{ts}")
    return "\n".join(lines)
