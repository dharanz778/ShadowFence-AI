"""HTTP endpoints for health, inspection, and gated proxying."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse

from app.firewall.engine import FirewallEngine
from app.gateway.downstream import DownstreamClient, DownstreamError
from app.schemas.firewall import FirewallVerdict, PromptRequest

logger = logging.getLogger(__name__)

router = APIRouter()


def get_firewall_engine(request: Request) -> FirewallEngine:
    """Retrieve the configured FirewallEngine instance from app state."""
    return request.app.state.firewall_engine


def get_downstream_client(request: Request) -> DownstreamClient:
    """Retrieve the configured DownstreamClient instance from app state."""
    return request.app.state.downstream_client


@router.get("/health", tags=["system"])
async def health_check() -> dict[str, str]:
    """Basic liveness endpoint."""
    return {"status": "ok"}


@router.post("/inspect", response_model=FirewallVerdict, tags=["firewall"])
async def inspect_prompt(
    payload: PromptRequest,
    engine: FirewallEngine = Depends(get_firewall_engine),
) -> FirewallVerdict:
    """Inspect a prompt and return the strict 5-field security verdict without forwarding."""
    return engine.inspect(payload.prompt)


@router.post(
    "/proxy",
    response_model=FirewallVerdict,
    responses={403: {"model": FirewallVerdict, "description": "Prompt blocked before reaching downstream model."}},
    tags=["gateway"],
)
async def proxy_prompt(
    payload: PromptRequest,
    response: Response,
    engine: FirewallEngine = Depends(get_firewall_engine),
    downstream: DownstreamClient = Depends(get_downstream_client),
) -> FirewallVerdict | JSONResponse:
    """Inspect a prompt first; block unsafe prompts before calling the downstream AI model."""
    verdict = engine.inspect(payload.prompt)

    if verdict.status == "BLOCKED":
        return JSONResponse(
            status_code=403,
            content=verdict.model_dump(),
            headers={"X-ShadowFence-Forwarded": "false"},
        )

    try:
        downstream_reply = await downstream.generate_response(payload.prompt, verdict.language)
    except DownstreamError as exc:
        logger.warning("Downstream request failed: %s", exc)
        raise HTTPException(status_code=502, detail="Upstream AI service error.") from exc

    response.headers["X-ShadowFence-Forwarded"] = "true"
    return FirewallVerdict(
        status=verdict.status,
        threat_score=verdict.threat_score,
        threat_type=verdict.threat_type,
        language=verdict.language,
        reason=f"{verdict.reason} Downstream response: {downstream_reply}",
    )
