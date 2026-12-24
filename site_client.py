"""Async HMAC-SHA256 client for Secondary-Admin Site & Cloud Drive Bridge (/api/v1/bot/**).

Compatible with EterMory backend Bot Bridge or any server implementing the same
timestamp + nonce + HMAC-SHA256 secondary-admin API contract.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from pathlib import Path
from typing import Any, TYPE_CHECKING
from urllib.parse import urlencode

if TYPE_CHECKING:
    import aiohttp


class SiteBridgeError(RuntimeError):
    """Raised when the Site/Pan Bot Bridge rejects or fails a request."""

    def __init__(self, status: int, message: str):
        super().__init__(f"[{status}] {message}")
        self.status = status
        self.message = message


def canonical_string(timestamp: int, nonce: str, method: str, path: str, query: str) -> str:
    """Canonical HMAC signing format: ts\\nnonce\\nMETHOD\\npath\\nquery."""
    return f"{timestamp}\n{nonce}\n{method.upper()}\n{path}\n{query}"


def sign_request(secret: str, timestamp: int, nonce: str, method: str, path: str, query: str) -> str:
    canonical = canonical_string(timestamp, nonce, method, path, query)
    return hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


class SiteBridgeClient:
    def __init__(self, base_url: str, token: str, timeout_seconds: int = 20):
        self.base_url = (base_url or "").strip().rstrip("/")
        self.token = (token or "").strip()
        self.timeout_seconds = max(5, int(timeout_seconds or 20))

    def configured(self) -> bool:
        return bool(self.base_url and len(self.token) >= 24)

    def _build_signed_headers(
        self,
        method: str,
        path: str,
        query: str,
        actor: str,
        extra: dict[str, str] | None = None,
    ) -> dict[str, str]:
        if not self.configured():
            raise SiteBridgeError(0, "尚未配置 site_bridge_url 或有效的 site_bridge_token（至少 24 位）")
        ts = int(time.time())
        nonce = secrets.token_hex(12)
        sig = sign_request(self.token, ts, nonce, method, path, query)
        headers = {
            "X-Bot-Timestamp": str(ts),
            "X-Bot-Nonce": nonce,
            "X-Bot-Signature": sig,
            "X-Bot-Actor": (actor or "bot")[:80],
        }
        if extra:
            headers.update(extra)
        return headers

    @staticmethod
    def _encode_query(params: dict[str, Any] | None) -> str:
        if not params:
            return ""
        clean = [(k, str(v)) for k, v in params.items() if v is not None and str(v) != ""]
        return urlencode(clean)

    @staticmethod
    def _preserve_encoded_url(raw_url: str) -> Any:
        """Prevent yarl/aiohttp from re-canonicalizing %2F back to '/' after HMAC signing."""
        try:
            from yarl import URL
            return URL(raw_url, encoded=True)
        except Exception:
            return raw_url

    async def request_json(
        self,
        method: str,
        path: str,
        actor: str = "bot",
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        query = self._encode_query(params)
        url = f"{self.base_url}{path}" + (f"?{query}" if query else "")
        headers = self._build_signed_headers(method, path, query, actor)
        import aiohttp

        timeout = aiohttp.ClientTimeout(total=self.timeout_seconds)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.request(method, self._preserve_encoded_url(url), headers=headers, json=json_body) as resp:
                return await self._parse_json_response(resp)

    async def upload_file_bytes(
        self,
        directory: str,
        filename: str,
        data: bytes,
        actor: str = "bot",
        provider: str | None = None,
        auto_rename: bool = True,
    ) -> dict[str, Any]:
        path = "/api/v1/bot/pan/upload"
        params: dict[str, Any] = {
            "directory": directory,
            "filename": filename,
            "autoRename": "true" if auto_rename else "false",
        }
        if provider:
            params["provider"] = provider
        query = self._encode_query(params)
        url = f"{self.base_url}{path}?{query}"
        headers = self._build_signed_headers(
            "POST",
            path,
            query,
            actor,
            extra={
                "Content-Type": "application/octet-stream",
                "Content-Length": str(len(data)),
            },
        )
        import aiohttp

        timeout = aiohttp.ClientTimeout(total=max(180, self.timeout_seconds * 4))
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(self._preserve_encoded_url(url), headers=headers, data=data) as resp:
                return await self._parse_json_response(resp)

    async def download_to_path(
        self,
        remote_path: str,
        dest: Path,
        actor: str = "bot",
        provider: str | None = None,
        max_bytes: int = 25 * 1024 * 1024,
    ) -> int:
        path = "/api/v1/bot/pan/download"
        params: dict[str, Any] = {"path": remote_path}
        if provider:
            params["provider"] = provider
        query = self._encode_query(params)
        url = f"{self.base_url}{path}?{query}"
        headers = self._build_signed_headers("GET", path, query, actor)
        import aiohttp

        timeout = aiohttp.ClientTimeout(total=max(180, self.timeout_seconds * 4))
        written = 0
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(self._preserve_encoded_url(url), headers=headers) as resp:
                if resp.status >= 400:
                    await self._parse_json_response(resp)
                with dest.open("wb") as fp:
                    async for chunk in resp.content.iter_chunked(65536):
                        written += len(chunk)
                        if written > max_bytes:
                            raise SiteBridgeError(413, "文件超过直传大小限制")
                        fp.write(chunk)
        return written

    async def download_bytes(
        self,
        remote_path: str,
        actor: str = "bot",
        provider: str | None = None,
        max_bytes: int = 128 * 1024,
    ) -> tuple[bytes, bool]:
        """Download up to max_bytes into memory. Returns (data, truncated)."""
        path = "/api/v1/bot/pan/download"
        params: dict[str, Any] = {"path": remote_path}
        if provider:
            params["provider"] = provider
        query = self._encode_query(params)
        url = f"{self.base_url}{path}?{query}"
        headers = self._build_signed_headers("GET", path, query, actor)
        import aiohttp

        timeout = aiohttp.ClientTimeout(total=max(60, self.timeout_seconds * 2))
        buf = bytearray()
        truncated = False
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(self._preserve_encoded_url(url), headers=headers) as resp:
                if resp.status >= 400:
                    await self._parse_json_response(resp)
                async for chunk in resp.content.iter_chunked(16384):
                    remaining = max_bytes - len(buf)
                    if remaining <= 0:
                        truncated = True
                        break
                    if len(chunk) > remaining:
                        buf.extend(chunk[:remaining])
                        truncated = True
                        break
                    buf.extend(chunk)
        return bytes(buf), truncated

    async def _parse_json_response(self, resp: aiohttp.ClientResponse) -> Any:
        text = await resp.text()
        if resp.status >= 400:
            msg = text.strip() or resp.reason or "Request failed"
            try:
                data = await resp.json(content_type=None)
                if isinstance(data, dict) and data.get("message"):
                    msg = str(data["message"])
            except Exception:
                pass
            raise SiteBridgeError(resp.status, msg)
        if not text.strip():
            return {}
        return await resp.json(content_type=None)

    # Domain helpers
    async def ping(self, actor: str = "bot") -> dict[str, Any]:
        return await self.request_json("GET", "/api/v1/bot/ping", actor=actor)

    async def stats_today(self, actor: str = "bot") -> dict[str, Any]:
        return await self.request_json("GET", "/api/v1/bot/stats/today", actor=actor)

    async def stats_recent(self, days: int = 7, actor: str = "bot") -> list[dict[str, Any]]:
        return await self.request_json("GET", "/api/v1/bot/stats/recent", actor=actor, params={"days": days})

    async def update_tagline(self, tagline: str, actor: str = "bot", footer: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"tagline": tagline}
        if footer is not None:
            body["footer"] = footer
        return await self.request_json("PATCH", "/api/v1/bot/site/tagline", actor=actor, json_body=body)

    async def list_contents(
        self,
        kind: str = "blog",
        q: str = "",
        status: str = "",
        size: int = 10,
        actor: str = "bot",
    ) -> dict[str, Any]:
        return await self.request_json(
            "GET",
            "/api/v1/bot/contents",
            actor=actor,
            params={"kind": kind, "q": q, "status": status, "size": size},
        )

    async def create_blog_draft(
        self,
        title: str,
        markdown: str,
        summary: str = "",
        tags: list[str] | None = None,
        series: str = "",
        actor: str = "bot",
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "title": title,
            "markdown": markdown,
            "summary": summary,
            "tags": tags or [],
        }
        if series:
            body["series"] = series
        return await self.request_json("POST", "/api/v1/bot/blog/draft", actor=actor, json_body=body)

    async def set_blog_publish(self, content_id: int, publish: bool, actor: str = "bot") -> dict[str, Any]:
        action = "publish" if publish else "unpublish"
        return await self.request_json("POST", f"/api/v1/bot/blog/{content_id}/{action}", actor=actor)

    async def update_anime_progress(
        self,
        watched_episodes: int,
        query: str = "",
        anime_id: int | None = None,
        released_episodes: int | None = None,
        actor: str = "bot",
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"watchedEpisodes": watched_episodes}
        if anime_id is not None:
            body["id"] = anime_id
        if query:
            body["query"] = query
        if released_episodes is not None and released_episodes > 0:
            body["releasedEpisodes"] = released_episodes
        return await self.request_json("POST", "/api/v1/bot/anime/progress", actor=actor, json_body=body)

    async def talk_status(self, actor: str = "bot") -> dict[str, Any]:
        return await self.request_json("GET", "/api/v1/bot/talk/status", actor=actor)

    async def talk_release(self, actor: str = "bot") -> dict[str, Any]:
        return await self.request_json("POST", "/api/v1/bot/talk/release", actor=actor)

    async def pan_space(self, actor: str = "bot") -> dict[str, Any]:
        return await self.request_json("GET", "/api/v1/bot/pan/space", actor=actor)

    async def pan_list(
        self,
        path: str = "public",
        provider: str = "",
        q: str = "",
        page: int = 0,
        size: int = 30,
        actor: str = "bot",
    ) -> dict[str, Any]:
        return await self.request_json(
            "GET",
            "/api/v1/bot/pan/files",
            actor=actor,
            params={"path": path, "provider": provider, "q": q, "page": page, "size": size},
        )

    async def pan_stat(self, path: str, provider: str = "", actor: str = "bot") -> dict[str, Any]:
        return await self.request_json(
            "GET",
            "/api/v1/bot/pan/stat",
            actor=actor,
            params={"path": path, "provider": provider},
        )

    async def pan_temp_link(
        self,
        path: str,
        provider: str = "",
        ttl_seconds: int = 600,
        actor: str = "bot",
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"path": path, "ttlSeconds": ttl_seconds}
        if provider:
            body["provider"] = provider
        return await self.request_json("POST", "/api/v1/bot/pan/temp-link", actor=actor, json_body=body)

    async def pan_set_download_key(
        self,
        path: str,
        key: str,
        provider: str = "",
        actor: str = "bot",
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"path": path, "key": key}
        if provider:
            body["provider"] = provider
        return await self.request_json("POST", "/api/v1/bot/pan/download-key", actor=actor, json_body=body)
