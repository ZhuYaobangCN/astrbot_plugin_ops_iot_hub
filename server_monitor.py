"""Zero-dependency server & AstrBot runtime status collector.

Designed to work cleanly inside Linux Docker containers, bare-metal Linux hosts,
and degrade gracefully on Windows/macOS development machines.
"""

from __future__ import annotations

import asyncio
import os
import platform
import re
import shutil
import socket
import time
from pathlib import Path
from typing import Any

_PROCESS_START_MONOTONIC = time.monotonic()

_SECRET_REDACT_PATTERNS = [
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{8,}", re.IGNORECASE), r"\1***"),
    (re.compile(r"(sk-[A-Za-z0-9]{10,})"), "sk-***"),
    (re.compile(r"(em_bot_[A-Za-z0-9_\-]{8,})"), "em_bot_***"),
    (re.compile(r"(X-API-Key:\s*)[^\s,;]+", re.IGNORECASE), r"\1***"),
]


def _read_proc_meminfo() -> dict[str, int] | None:
    p = Path("/proc/meminfo")
    if not p.is_file():
        return None
    values: dict[str, int] = {}
    try:
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split(":")
            if len(parts) != 2:
                continue
            key = parts[0].strip()
            num_tokens = parts[1].strip().split()
            if not num_tokens or not num_tokens[0].isdigit():
                continue
            values[key] = int(num_tokens[0]) * 1024
    except OSError:
        return None
    total = values.get("MemTotal", 0)
    avail = values.get("MemAvailable", values.get("MemFree", 0))
    used = max(0, total - avail)
    swap_total = values.get("SwapTotal", 0)
    swap_free = values.get("SwapFree", 0)
    return {
        "totalBytes": total,
        "availableBytes": avail,
        "usedBytes": used,
        "usedPercent": round(used * 100.0 / total, 1) if total > 0 else 0.0,
        "swapTotalBytes": swap_total,
        "swapUsedBytes": max(0, swap_total - swap_free),
    }


def _read_proc_uptime() -> float | None:
    p = Path("/proc/uptime")
    if not p.is_file():
        return None
    try:
        first = p.read_text(encoding="utf-8", errors="ignore").strip().split()[0]
        return float(first)
    except Exception:
        return None


def _read_loadavg() -> tuple[float, float, float] | None:
    if hasattr(os, "getloadavg"):
        try:
            a, b, c = os.getloadavg()
            return round(a, 2), round(b, 2), round(c, 2)
        except OSError:
            pass
    p = Path("/proc/loadavg")
    if p.is_file():
        try:
            parts = p.read_text(encoding="utf-8", errors="ignore").strip().split()
            if len(parts) >= 3:
                return round(float(parts[0]), 2), round(float(parts[1]), 2), round(float(parts[2]), 2)
        except Exception:
            pass
    return None


def _read_cpu_stat_sample() -> tuple[int, int] | None:
    p = Path("/proc/stat")
    if not p.is_file():
        return None
    try:
        first = p.read_text(encoding="utf-8", errors="ignore").splitlines()[0]
        if not first.startswith("cpu "):
            return None
        nums = [int(x) for x in first.split()[1:] if x.isdigit()]
        if len(nums) < 4:
            return None
        idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
        total = sum(nums)
        return idle, total
    except Exception:
        return None


def _read_process_rss_bytes() -> int | None:
    p = Path("/proc/self/status")
    if not p.is_file():
        return None
    try:
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("VmRSS:"):
                tok = line.split(":")[1].strip().split()[0]
                if tok.isdigit():
                    return int(tok) * 1024
    except OSError:
        return None
    return None


def _collect_disks(paths: list[str]) -> list[dict[str, Any]]:
    targets = [str(p).strip() for p in (paths or ["/"]) if str(p).strip()]
    if not targets:
        targets = ["/"]
    seen: set[str] = set()
    results: list[dict[str, Any]] = []
    for mount in targets:
        if mount in seen:
            continue
        seen.add(mount)
        try:
            usage = shutil.disk_usage(mount)
            used_pct = round(usage.used * 100.0 / usage.total, 1) if usage.total > 0 else 0.0
            results.append(
                {
                    "path": mount,
                    "totalBytes": usage.total,
                    "usedBytes": usage.used,
                    "freeBytes": usage.free,
                    "usedPercent": used_pct,
                }
            )
        except OSError:
            continue
    return results


async def collect_server_status(disk_paths: list[str] | None = None) -> dict[str, Any]:
    """Collect host/container CPU, load, memory, disk, uptime, and AstrBot process metrics."""
    cpu_percent: float | None = None
    sample1 = _read_cpu_stat_sample()
    if sample1 is not None:
        await asyncio.sleep(0.18)
        sample2 = _read_cpu_stat_sample()
        if sample2 is not None:
            d_idle = sample2[0] - sample1[0]
            d_total = sample2[1] - sample1[1]
            if d_total > 0:
                cpu_percent = round(max(0.0, min(100.0, (1.0 - d_idle / d_total) * 100.0)), 1)

    in_docker = Path("/.dockerenv").exists()
    return {
        "hostname": socket.gethostname(),
        "platform": f"{platform.system()} {platform.release()}",
        "architecture": platform.machine(),
        "inDocker": in_docker,
        "cpuCores": os.cpu_count() or 1,
        "cpuPercent": cpu_percent,
        "loadAverage": _read_loadavg(),
        "memory": _read_proc_meminfo(),
        "disks": _collect_disks(disk_paths or ["/"]),
        "hostUptimeSeconds": _read_proc_uptime(),
        "processPid": os.getpid(),
        "processRssBytes": _read_process_rss_bytes(),
        "processUptimeSeconds": max(0.0, time.monotonic() - _PROCESS_START_MONOTONIC),
    }


def _redact_line(line: str) -> str:
    clean = line
    for pat, repl in _SECRET_REDACT_PATTERNS:
        clean = pat.sub(repl, clean)
    return clean


def scan_recent_log_anomalies(
    configured_path: str = "",
    max_lines: int = 12,
    scan_tail_bytes: int = 128 * 1024,
) -> dict[str, Any]:
    """Tail recent lines from the configured log file and extract ERROR/WARN/OOM/watchdog hits."""
    candidates: list[Path] = []
    if configured_path and configured_path.strip():
        candidates.append(Path(configured_path.strip()))
    candidates.extend(
        [
            Path("/AstrBot/data/logs/event_loop_watchdog.log"),
            Path("/AstrBot/data/logs/astrbot.log"),
        ]
    )

    chosen: Path | None = None
    for cand in candidates:
        if cand.is_file():
            chosen = cand
            break

    if chosen is None:
        return {"found": False, "path": configured_path or "", "anomalies": [], "totalScanned": 0}

    try:
        size = chosen.stat().st_size
        with chosen.open("rb") as fp:
            if size > scan_tail_bytes:
                fp.seek(size - scan_tail_bytes)
            raw = fp.read().decode("utf-8", errors="replace")
    except OSError as exc:
        return {"found": False, "path": str(chosen), "error": str(exc), "anomalies": [], "totalScanned": 0}

    lines = raw.splitlines()
    keywords = ("ERROR", "[ERRO]", "CRITICAL", "Traceback", "OutOfMemory", "OOM", "blocked", "WATCHDOG")
    hits: list[str] = []
    for ln in lines:
        if any(k in ln for k in keywords):
            hits.append(_redact_line(ln.strip())[:240])
    limit = max(1, min(30, int(max_lines or 12)))
    return {
        "found": True,
        "path": str(chosen),
        "totalScanned": len(lines),
        "anomalyCount": len(hits),
        "anomalies": hits[-limit:],
    }
