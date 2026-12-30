"""Unit tests for environment configuration validation."""

import pytest

from app.config import Settings


@pytest.mark.parametrize("raw_value", ["nan", "NaN", "inf", "-inf", "Infinity"])
def test_block_threshold_rejects_non_finite_floats(monkeypatch: pytest.MonkeyPatch, raw_value: str) -> None:
    monkeypatch.setenv("BLOCK_THRESHOLD", raw_value)
    with pytest.raises(ValueError, match="finite float"):
        Settings.from_env()


@pytest.mark.parametrize("raw_value", ["nan", "inf", "-inf"])
def test_upstream_timeout_rejects_non_finite_floats(monkeypatch: pytest.MonkeyPatch, raw_value: str) -> None:
    monkeypatch.setenv("UPSTREAM_TIMEOUT_SECONDS", raw_value)
    with pytest.raises(ValueError, match="finite float"):
        Settings.from_env()


def test_settings_defaults_load_cleanly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BLOCK_THRESHOLD", raising=False)
    monkeypatch.delenv("UPSTREAM_TIMEOUT_SECONDS", raising=False)
    settings = Settings.from_env()
    assert settings.block_threshold == 0.7
    assert settings.upstream_timeout_seconds == 10.0
