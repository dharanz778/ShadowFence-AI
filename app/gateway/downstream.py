"""Downstream AI gateway client (mock mode by default, optional upstream HTTP forwarding)."""

from __future__ import annotations

from typing import Any


class DownstreamError(RuntimeError):
    """Raised when forwarding a safe prompt to the upstream AI service fails."""


class DownstreamClient:
    """Forwards approved prompts to a configured upstream AI endpoint or returns a mock reply."""

    def __init__(
        self,
        upstream_url: str | None = None,
        timeout_seconds: float = 10.0,
        api_key: str | None = None,
    ) -> None:
        self.upstream_url = upstream_url
        self.timeout_seconds = timeout_seconds
        self.api_key = api_key

    async def generate_response(self, prompt: str, language: str = "en") -> str:
        """Send an approved prompt to the downstream AI model and return its text response."""
        if not self.upstream_url:
            preview = prompt.strip().replace("\n", " ")
            if len(preview) > 80:
                preview = preview[:77] + "..."
            return f"[MockAI:{language}] Safely processed prompt: {preview}"

        try:
            import httpx
        except ImportError as exc:
            raise DownstreamError("httpx is required when UPSTREAM_URL is configured.") from exc

        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        try:
            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                resp = await client.post(
                    self.upstream_url,
                    json={"prompt": prompt, "language": language},
                    headers=headers,
                )
                resp.raise_for_status()
        except httpx.HTTPError as exc:
            raise DownstreamError(f"Upstream AI request failed: {exc}") from exc

        try:
            payload = resp.json()
        except ValueError:
            return resp.text.strip()
        return _extract_text(payload, resp.text)


def _extract_text(payload: Any, fallback: str) -> str:
    """Extract a readable text response from common upstream JSON shapes."""
    if isinstance(payload, dict):
        for key in ("response", "output", "text", "answer", "message"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                return value
    return fallback.strip()
