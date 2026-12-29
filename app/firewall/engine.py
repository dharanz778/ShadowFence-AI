"""Core firewall inspection engine combining normalization, language detection, and rule scoring."""

from __future__ import annotations

from collections import defaultdict

from app.firewall.language import detect_language
from app.firewall.normalizer import normalize_for_matching, normalize_text
from app.firewall.rules import RULES, DetectionRule
from app.schemas.firewall import FirewallVerdict, ThreatType


class FirewallEngine:
    """Deterministic rule-based prompt inspection engine (research prototype)."""

    def __init__(self, block_threshold: float = 0.7, rules: tuple[DetectionRule, ...] = RULES) -> None:
        if not 0.0 <= block_threshold <= 1.0:
            raise ValueError(f"block_threshold must be in [0.0, 1.0], got {block_threshold}")
        self.block_threshold = block_threshold
        self.rules = rules

    def inspect(self, prompt: str) -> FirewallVerdict:
        """Evaluate a prompt and return a strict 5-field FirewallVerdict."""
        cleaned = normalize_text(prompt)
        match_text = normalize_for_matching(prompt)
        language = detect_language(cleaned)

        matched: list[DetectionRule] = [
            rule for rule in self.rules if rule.pattern.search(match_text)
        ]

        if not matched:
            return FirewallVerdict(
                status="SAFE",
                threat_score=0.0,
                threat_type="none",
                language=language,
                reason="No threat patterns detected.",
            )

        # Combine rule weights: strongest match + diminishing contribution per extra match.
        sorted_matches = sorted(matched, key=lambda r: r.weight, reverse=True)
        score = sorted_matches[0].weight
        for extra in sorted_matches[1:]:
            score += 0.08 * extra.weight
        threat_score = round(min(1.0, score), 2)

        # Determine dominant threat category by summed weight (tie-broken by max single weight).
        category_totals: dict[ThreatType, float] = defaultdict(float)
        category_max: dict[ThreatType, float] = defaultdict(float)
        for rule in matched:
            category_totals[rule.threat_type] += rule.weight
            category_max[rule.threat_type] = max(category_max[rule.threat_type], rule.weight)

        dominant_type: ThreatType = max(
            category_totals.keys(),
            key=lambda cat: (category_totals[cat], category_max[cat]),
        )
        top_reason = next(r.description for r in sorted_matches if r.threat_type == dominant_type)

        if threat_score >= self.block_threshold:
            return FirewallVerdict(
                status="BLOCKED",
                threat_score=threat_score,
                threat_type=dominant_type,
                language=language,
                reason=f"Blocked (score {threat_score:.2f} >= threshold {self.block_threshold:.2f}): {top_reason}",
            )

        return FirewallVerdict(
            status="SAFE",
            threat_score=threat_score,
            threat_type="none",
            language=language,
            reason=(
                f"Allowed (score {threat_score:.2f} < threshold {self.block_threshold:.2f}); "
                f"low-confidence signal noted: {top_reason}"
            ),
        )
