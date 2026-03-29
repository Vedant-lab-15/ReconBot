"""
Async HTTP client with:
- Rate limiting (token bucket per host)
- Automatic retries with exponential backoff
- Proxy support
- Consistent error handling
"""

import asyncio
import time
from typing import Any
import aiohttp
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type

from reconbot.config import settings
from reconbot.utils.logger import get_logger

log = get_logger(__name__)

# Per-host rate limiter state
_rate_limiters: dict[str, float] = {}
_rate_lock = asyncio.Lock()


async def _rate_limit(host: str) -> None:
    """Simple token bucket: enforce min interval between requests to same host."""
    min_interval = 1.0 / settings.rate_limit_rps
    async with _rate_lock:
        last = _rate_limiters.get(host, 0.0)
        now = time.monotonic()
        wait = min_interval - (now - last)
        if wait > 0:
            await asyncio.sleep(wait)
        _rate_limiters[host] = time.monotonic()


class AsyncHTTPClient:
    """
    Reusable async HTTP client. Use as an async context manager:

        async with AsyncHTTPClient() as client:
            data = await client.get_json("https://example.com/api")
    """

    def __init__(self, headers: dict[str, str] | None = None):
        self._headers = {
            "User-Agent": "ReconBot/1.0 (passive-recon; github.com/reconbot)",
            **(headers or {}),
        }
        self._session: aiohttp.ClientSession | None = None

    async def __aenter__(self) -> "AsyncHTTPClient":
        connector = aiohttp.TCPConnector(ssl=False, limit=20)
        timeout = aiohttp.ClientTimeout(total=settings.request_timeout)
        self._session = aiohttp.ClientSession(
            headers=self._headers,
            connector=connector,
            timeout=timeout,
        )
        return self

    async def __aexit__(self, *_: Any) -> None:
        if self._session:
            await self._session.close()

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=2, max=10),
        retry=retry_if_exception_type((aiohttp.ClientError, asyncio.TimeoutError)),
        reraise=True,
    )
    async def get_json(self, url: str, **kwargs: Any) -> dict | list | None:
        """GET request returning parsed JSON, or None on failure."""
        from urllib.parse import urlparse
        host = urlparse(url).netloc
        await _rate_limit(host)

        proxy = settings.http_proxy or None
        try:
            async with self._session.get(url, proxy=proxy, **kwargs) as resp:
                if resp.status == 200:
                    return await resp.json(content_type=None)
                log.debug("HTTP %s for %s", resp.status, url)
                return None
        except Exception as e:
            log.debug("Request failed for %s: %s", url, e)
            raise

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=2, max=10),
        retry=retry_if_exception_type((aiohttp.ClientError, asyncio.TimeoutError)),
        reraise=True,
    )
    async def get_text(self, url: str, **kwargs: Any) -> str | None:
        """GET request returning raw text, or None on failure."""
        from urllib.parse import urlparse
        host = urlparse(url).netloc
        await _rate_limit(host)

        proxy = settings.http_proxy or None
        try:
            async with self._session.get(url, proxy=proxy, **kwargs) as resp:
                if resp.status == 200:
                    return await resp.text()
                return None
        except Exception as e:
            log.debug("Request failed for %s: %s", url, e)
            raise
