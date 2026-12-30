"""Application configuration loaded from environment variables."""

from __future__ import annotations

import math
import os
from dataclasses import dataclass


def _parse_float(env_name: str, default: float, *, minimum: float, maximum: float | None = None) -> float:
    raw = os.getenv(env_name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"{env_name} must be a float, got {raw!r}") from exc
    if not math.isfinite(value):
        raise ValueError(f"{env_name} must be a finite float, got {raw!r}")
    if value < minimum or (maximum is not None and value > maximum):
        bound = f"[{minimum}, {maximum}]" if maximum is not None else f">= {minimum}"
        raise ValueError(f"{env_name} must be in {bound}, got {value}")
    return value


@dataclass(frozen=True)
class Settings:
    """Runtime settings for the ShadowFence-AI firewall prototype."""

    app_name: str = "ShadowFence-AI"
    app_version: str = "0.1.0"
    block_threshold: float = 0.7
    upstream_url: str | None = None
    upstream_timeout_seconds: float = 10.0
    upstream_api_key: str | None = None

    @classmethod
    def from_env(cls) -> Settings:
        """Build settings from environment variables."""
        upstream_url = os.getenv("UPSTREAM_URL", "").strip() or None
        upstream_api_key = os.getenv("UPSTREAM_API_KEY", "").strip() or None
        return cls(
            app_name=os.getenv("APP_NAME", "ShadowFence-AI"),
            app_version=os.getenv("APP_VERSION", "0.1.0"),
            block_threshold=_parse_float("BLOCK_THRESHOLD", 0.7, minimum=0.0, maximum=1.0),
            upstream_url=upstream_url,
            upstream_timeout_seconds=_parse_float("UPSTREAM_TIMEOUT_SECONDS", 10.0, minimum=0.1),
            upstream_api_key=upstream_api_key,
        )


def get_settings() -> Settings:
    """Return current runtime settings from the environment."""
    return Settings.from_env()
