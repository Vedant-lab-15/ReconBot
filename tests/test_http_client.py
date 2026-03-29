"""
Tests for the async HTTP client — rate limiting, retries, error handling.
"""

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch, PropertyMock
import pytest
import aiohttp

from reconbot.utils.http_client import AsyncHTTPClient, _rate_limiters


class TestAsyncHTTPClient:
    @pytest.mark.asyncio
    async def test_get_json_returns_parsed_data(self):
        mock_resp = AsyncMock()
        mock_resp.status = 200
        mock_resp.json = AsyncMock(return_value={"key": "value"})
        mock_resp.__aenter__ = AsyncMock(return_value=mock_resp)
        mock_resp.__aexit__ = AsyncMock(return_value=False)

        async with AsyncHTTPClient() as client:
            client._session = AsyncMock()
            client._session.get = MagicMock(return_value=mock_resp)
            with patch("reconbot.utils.http_client._rate_limit", new_callable=AsyncMock):
                result = await client.get_json("https://example.com/api")

        assert result == {"key": "value"}

    @pytest.mark.asyncio
    async def test_get_json_returns_none_on_non_200(self):
        mock_resp = AsyncMock()
        mock_resp.status = 404
        mock_resp.__aenter__ = AsyncMock(return_value=mock_resp)
        mock_resp.__aexit__ = AsyncMock(return_value=False)

        async with AsyncHTTPClient() as client:
            client._session = AsyncMock()
            client._session.get = MagicMock(return_value=mock_resp)
            with patch("reconbot.utils.http_client._rate_limit", new_callable=AsyncMock):
                result = await client.get_json("https://example.com/api")

        assert result is None

    @pytest.mark.asyncio
    async def test_get_text_returns_string(self):
        mock_resp = AsyncMock()
        mock_resp.status = 200
        mock_resp.text = AsyncMock(return_value="hello world")
        mock_resp.__aenter__ = AsyncMock(return_value=mock_resp)
        mock_resp.__aexit__ = AsyncMock(return_value=False)

        async with AsyncHTTPClient() as client:
            client._session = AsyncMock()
            client._session.get = MagicMock(return_value=mock_resp)
            with patch("reconbot.utils.http_client._rate_limit", new_callable=AsyncMock):
                result = await client.get_text("https://example.com/page")

        assert result == "hello world"

    @pytest.mark.asyncio
    async def test_context_manager_creates_and_closes_session(self):
        with patch("aiohttp.ClientSession") as mock_session_cls:
            mock_session = AsyncMock()
            mock_session.close = AsyncMock()
            mock_session_cls.return_value = mock_session

            async with AsyncHTTPClient() as client:
                assert client._session is not None

            mock_session.close.assert_called_once()

    @pytest.mark.asyncio
    async def test_custom_headers_merged(self):
        with patch("aiohttp.ClientSession") as mock_session_cls:
            mock_session_cls.return_value = AsyncMock()
            mock_session_cls.return_value.close = AsyncMock()

            async with AsyncHTTPClient(headers={"X-Custom": "test"}) as client:
                pass

            call_kwargs = mock_session_cls.call_args[1]
            assert call_kwargs["headers"]["X-Custom"] == "test"
            assert "User-Agent" in call_kwargs["headers"]


class TestRateLimiter:
    @pytest.mark.asyncio
    async def test_rate_limiter_enforces_delay(self):
        """Two rapid requests to same host should have a delay between them."""
        import time
        from reconbot.utils.http_client import _rate_limit, _rate_limiters

        # Clear state
        _rate_limiters.clear()

        with patch("reconbot.utils.http_client.settings") as mock_settings:
            mock_settings.rate_limit_rps = 2.0  # 0.5s between requests

            t0 = asyncio.get_event_loop().time()
            await _rate_limit("testhost.com")
            await _rate_limit("testhost.com")
            t1 = asyncio.get_event_loop().time()

        # Second call should have waited ~0.5s
        assert (t1 - t0) >= 0.4

    @pytest.mark.asyncio
    async def test_different_hosts_not_rate_limited_together(self):
        """Requests to different hosts should not block each other."""
        from reconbot.utils.http_client import _rate_limit, _rate_limiters
        _rate_limiters.clear()

        with patch("reconbot.utils.http_client.settings") as mock_settings:
            mock_settings.rate_limit_rps = 2.0

            import time
            t0 = time.monotonic()
            await _rate_limit("host-a.com")
            await _rate_limit("host-b.com")  # different host — no wait
            elapsed = time.monotonic() - t0

        assert elapsed < 0.3  # should be near-instant
