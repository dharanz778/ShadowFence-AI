"""FastAPI application factory and default ASGI entrypoint."""

from __future__ import annotations

from fastapi import FastAPI

from app.api.routes import router
from app.config import Settings, get_settings
from app.firewall.engine import FirewallEngine
from app.gateway.downstream import DownstreamClient


def create_app(
    settings: Settings | None = None,
    *,
    firewall_engine: FirewallEngine | None = None,
    downstream_client: DownstreamClient | None = None,
) -> FastAPI:
    """Create and configure a ShadowFence-AI FastAPI application instance."""
    cfg = settings or get_settings()

    app = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        description=(
            "Research prototype for a multilingual rule-based AI security firewall "
            "and API gateway supporting English, Tamil, Tanglish, and Hindi."
        ),
    )

    app.state.settings = cfg
    app.state.firewall_engine = firewall_engine or FirewallEngine(block_threshold=cfg.block_threshold)
    app.state.downstream_client = downstream_client or DownstreamClient(
        upstream_url=cfg.upstream_url,
        timeout_seconds=cfg.upstream_timeout_seconds,
        api_key=cfg.upstream_api_key,
    )

    app.include_router(router)
    return app


app = create_app()
