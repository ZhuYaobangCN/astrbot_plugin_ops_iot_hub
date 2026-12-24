"""Generic HTTP/HTTPS website availability, latency, and TLS certificate expiry prober.

Works with any public or LAN HTTP/HTTPS URL without requiring any special backend.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import re
import socket
import ssl
import time
from typing import Any
from urllib.parse import urlparse

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _fetch_tls_days_sync(host: str, port: int, timeout: float) -> tuple[int | None, str | None]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter") if cert else None
                if not not_after:
                    return None, None
                expires = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
                now = dt.datetime.now(dt.timezone.utc)
                days = int((expires - now).total_seconds() // 86400)
                return days, expires.strftime("%Y-%m-%d")
    except Exception:
        return None, None


def normalize_probe_url(raw_url: str) -> str:
    url = (raw_url or "").strip()
    if not url:
        return ""
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("仅支持有效的 http:// 或 https:// 网址")
    return url


async def probe_website(raw_url: str, timeout_seconds: int = 10) -> dict[str, Any]:
    """Probe a single HTTP/HTTPS URL for status, latency, title, and TLS cert days left."""
    url = normalize_probe_url(raw_url)
    parsed = urlparse(url)
    timeout_val = max(3, min(30, int(timeout_seconds or 10)))

    import aiohttp

    started = time.perf_counter()
    result: dict[str, Any] = {
        "url": url,
        "ok": False,
        "status": None,
        "latencyMs": None,
        "finalUrl": url,
        "title": "",
        "tlsDaysLeft": None,
        "tlsExpires": None,
        "error": "",
    }
    try:
        timeout = aiohttp.ClientTimeout(total=timeout_val)
        headers = {"User-Agent": "AstrBot-OpsIoTHub-Probe/1.0"}
        async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
            async with session.get(url, allow_redirects=True) as resp:
                latency_ms = int(round((time.perf_counter() - started) * 1000))
                result["status"] = resp.status
                result["ok"] = 200 <= resp.status < 400
                result["latencyMs"] = latency_ms
                result["finalUrl"] = str(resp.url)
                ctype = (resp.headers.get("Content-Type") or "").lower()
                if "text/html" in ctype:
                    chunk = await resp.content.read(16384)
                    text = chunk.decode("utf-8", errors="ignore")
                    m = _TITLE_RE.search(text)
                    if m:
                        result["title"] = re.sub(r"\s+", " ", m.group(1)).strip()[:80]
    except Exception as exc:
        result["latencyMs"] = int(round((time.perf_counter() - started) * 1000))
        result["error"] = str(exc)[:180]

    if parsed.scheme == "https" and parsed.hostname:
        port = parsed.port or 443
        loop = asyncio.get_running_loop()
        days_left, expires_str = await loop.run_in_executor(
            None, _fetch_tls_days_sync, parsed.hostname, port, min(float(timeout_val), 6.0)
        )
        result["tlsDaysLeft"] = days_left
        result["tlsExpires"] = expires_str

    return result


async def probe_websites(urls: list[str], timeout_seconds: int = 10) -> list[dict[str, Any]]:
    clean = [u.strip() for u in (urls or []) if u and u.strip()]
    if not clean:
        return []
    tasks = [probe_website(u, timeout_seconds=timeout_seconds) for u in clean[:12]]
    return list(await asyncio.gather(*tasks))
