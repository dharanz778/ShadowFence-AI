"""Unit tests for DownstreamClient response parsing and error handling."""

import asyncio

import httpx
import pytest

from app.gateway.downstream import DownstreamClient, DownstreamError


def test_downstream_handles_non_json_200_response(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeAsyncClient:
        def __init__(self, timeout: float) -> None:
            self.timeout = timeout

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb) -> None:
            return None

        async def post(self, url: str, json: dict, headers: dict) -> httpx.Response:
            return httpx.Response(
                status_code=200,
                text="  plain text upstream reply  ",
                headers={"Content-Type": "text/plain"},
                request=httpx.Request("POST", url),
            )

    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)
    client = DownstreamClient(upstream_url="https://upstream.example/generate")
    reply = asyncio.run(client.generate_response("Hello", "en"))
    assert reply == "plain text upstream reply"


def test_downstream_extracts_json_response_field(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeAsyncClient:
        def __init__(self, timeout: float) -> None:
            self.timeout = timeout

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb) -> None:
            return None

        async def post(self, url: str, json: dict, headers: dict) -> httpx.Response:
            return httpx.Response(
                status_code=200,
                json={"response": "structured reply"},
                request=httpx.Request("POST", url),
            )

    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)
    client = DownstreamClient(upstream_url="https://upstream.example/generate")
    reply = asyncio.run(client.generate_response("Hello", "en"))
    assert reply == "structured reply"


def test_downstream_raises_downstream_error_on_http_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeAsyncClient:
        def __init__(self, timeout: float) -> None:
            self.timeout = timeout

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb) -> None:
            return None

        async def post(self, url: str, json: dict, headers: dict) -> httpx.Response:
            return httpx.Response(
                status_code=503,
                text="Service Unavailable",
                request=httpx.Request("POST", url),
            )

    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)
    client = DownstreamClient(upstream_url="https://upstream.example/generate")
    with pytest.raises(DownstreamError, match="Upstream AI request failed"):
        asyncio.run(client.generate_response("Hello", "en"))
