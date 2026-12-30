"""Request and response models for ShadowFence-AI endpoints."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

VerdictStatus = Literal["SAFE", "BLOCKED"]

ThreatType = Literal[
    "none",
    "prompt_injection",
    "jailbreak",
    "system_prompt_extraction",
    "data_exfiltration",
    "role_hijacking",
]

DetectedLanguage = Literal["en", "ta", "tanglish", "hi", "mixed", "unknown"]


class PromptRequest(BaseModel):
    """Inbound prompt payload for /inspect and /proxy."""

    model_config = ConfigDict(extra="ignore")

    prompt: str = Field(..., min_length=1, max_length=16000, description="User prompt text to inspect.")
    metadata: dict[str, Any] | None = Field(
        default=None,
        description="Optional request metadata (accepted for gateway compatibility; ignored by rules).",
    )

    @field_validator("prompt")
    @classmethod
    def reject_blank_prompt(cls, value: str) -> str:
        """Reject prompts containing only whitespace without mutating valid inputs."""
        if not value.strip():
            raise ValueError("prompt must not be empty or whitespace only.")
        return value


class FirewallVerdict(BaseModel):
    """Strict 5-field API response returned by /inspect and /proxy."""

    model_config = ConfigDict(extra="forbid")

    status: VerdictStatus
    threat_score: float = Field(..., ge=0.0, le=1.0)
    threat_type: ThreatType
    language: DetectedLanguage
    reason: str
