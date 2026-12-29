"""Text normalization utilities to reduce basic obfuscation before rule matching."""

from __future__ import annotations

import re
import unicodedata

# Zero-width, BOM, soft-hyphen, and bidirectional override characters often used to evade regexes.
_INVISIBLE_CHARS_RE = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e"
    r"\u200b\u200c\u200d\u200e\u200f"
    r"\u202a-\u202e\u2060-\u206f\ufeff]"
)
_WHITESPACE_RE = re.compile(r"\s+")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def normalize_text(text: str) -> str:
    """Normalize Unicode, remove invisible/control characters, and collapse whitespace."""
    normalized = unicodedata.normalize("NFKC", text)
    normalized = _INVISIBLE_CHARS_RE.sub("", normalized)
    normalized = _CONTROL_CHARS_RE.sub(" ", normalized)
    normalized = _WHITESPACE_RE.sub(" ", normalized).strip()
    return normalized


def normalize_for_matching(text: str) -> str:
    """Return a normalized, lowercased string suitable for case-insensitive rule matching."""
    return normalize_text(text).lower()
