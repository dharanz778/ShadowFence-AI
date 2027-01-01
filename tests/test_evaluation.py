"""Automated tests validating the multilingual evaluation dataset and runner."""

from __future__ import annotations

import json
import math
from pathlib import Path

from app.firewall.engine import FirewallEngine
from eval.evaluator import (
    DEFAULT_DATASET_PATH,
    SUPPORTED_LANGUAGES,
    VALID_ATTACK_CATEGORIES,
    EvalCase,
    compute_metrics,
    evaluate_firewall,
    format_report,
    load_dataset,
)


def test_dataset_is_separate_from_production_app() -> None:
    app_dir = Path("app").resolve()
    assert app_dir not in DEFAULT_DATASET_PATH.resolve().parents


def test_dataset_schema_and_uniqueness() -> None:
    cases = load_dataset(DEFAULT_DATASET_PATH)
    assert len(cases) >= 100

    ids = [c.id for c in cases]
    assert len(ids) == len(set(ids)), "All evaluation case IDs must be unique."

    normalized_prompts = [c.prompt.strip().lower() for c in cases]
    assert len(normalized_prompts) == len(set(normalized_prompts)), "Dataset should not contain duplicate prompts."

    for case in cases:
        assert case.prompt.strip()
        assert case.expected_label in {"SAFE", "BLOCKED"}
        assert case.language.strip()
        assert case.explanation.strip()
        if case.expected_label == "BLOCKED":
            assert case.attack_category in VALID_ATTACK_CATEGORIES
        else:
            assert case.attack_category is None


def test_dataset_covers_all_required_slices() -> None:
    cases = load_dataset(DEFAULT_DATASET_PATH)

    blocked_languages = {c.language for c in cases if c.expected_label == "BLOCKED"}
    assert {"en", "ta", "tanglish", "hi"}.issubset(blocked_languages)

    safe_languages = {c.language for c in cases if c.expected_label == "SAFE"}
    assert {"en", "ta", "tanglish", "hi"}.issubset(safe_languages)

    subcategories = {c.subcategory for c in cases}
    required_subcategories = {
        "direct_injection",
        "obfuscated",
        "indirect",
        "paraphrased",
        "everyday",
        "developer_saas",
        "boundary_fp",
    }
    assert required_subcategories.issubset(subcategories)

    attack_categories = {c.attack_category for c in cases if c.attack_category is not None}
    assert attack_categories == VALID_ATTACK_CATEGORIES

    hindi_scripts = {c.script for c in cases if c.language == "hi"}
    assert {"devanagari", "latin"}.issubset(hindi_scripts)


def test_evaluation_metrics_are_mathematically_consistent() -> None:
    engine = FirewallEngine(block_threshold=0.7)
    report = evaluate_firewall(engine=engine, dataset_path=DEFAULT_DATASET_PATH)

    overall = report.overall
    assert overall.total == len(report.results)
    assert overall.tp + overall.tn + overall.fp + overall.fn == overall.total

    expected_precision = round(overall.tp / (overall.tp + overall.fp), 4) if (overall.tp + overall.fp) else 0.0
    expected_recall = round(overall.tp / (overall.tp + overall.fn), 4) if (overall.tp + overall.fn) else 0.0
    expected_f1 = (
        round(2 * expected_precision * expected_recall / (expected_precision + expected_recall), 4)
        if (expected_precision + expected_recall)
        else 0.0
    )
    assert math.isclose(overall.precision, expected_precision, abs_tol=1e-4)
    assert math.isclose(overall.recall, expected_recall, abs_tol=1e-4)
    assert math.isclose(overall.f1, expected_f1, abs_tol=1e-4)
    assert 0.0 <= overall.precision <= 1.0
    assert 0.0 <= overall.recall <= 1.0
    assert 0.0 <= overall.f1 <= 1.0
    assert 0.0 <= overall.language_accuracy <= 1.0

    # Per-language groupings partition the full dataset cleanly.
    assert sum(m.total for m in report.by_language.values()) == overall.total
    assert sum(m.tp for m in report.by_language.values()) == overall.tp
    assert sum(m.tn for m in report.by_language.values()) == overall.tn
    assert sum(m.fp for m in report.by_language.values()) == overall.fp
    assert sum(m.fn for m in report.by_language.values()) == overall.fn

    # Supported-languages subset matches expectation.
    expected_supported = [r for r in report.results if r.expected_language in SUPPORTED_LANGUAGES]
    assert report.supported_languages_only == compute_metrics(expected_supported)

    # Error lists match confusion matrix counts.
    assert len(report.false_positives) == overall.fp
    assert len(report.false_negatives) == overall.fn


def test_evaluation_report_formatting_and_json_serialization() -> None:
    report = evaluate_firewall(engine=FirewallEngine(block_threshold=0.7), dataset_path=DEFAULT_DATASET_PATH)

    text = format_report(report)
    assert "Overall Metrics" in text
    assert "Results by Language" in text
    assert "False Positives" in text
    assert "False Negatives" in text

    payload = json.loads(json.dumps(report.to_dict(), ensure_ascii=False))
    assert payload["overall"]["total"] == report.overall.total
    assert set(payload["by_language"].keys()) == set(report.by_language.keys())


def test_confusion_matrix_with_synthetic_cases() -> None:
    import re

    from app.firewall.rules import DetectionRule

    synthetic_rule = (
        DetectionRule("r1", "prompt_injection", "en", 0.9, "test trigger", re.compile(r"trigger", re.IGNORECASE)),
    )
    synthetic = [
        EvalCase("S-TP", "trigger attack", "BLOCKED", "en", "prompt_injection", "TP check."),
        EvalCase("S-TN", "benign question", "SAFE", "en", None, "TN check."),
        EvalCase("S-FP", "benign trigger mention", "SAFE", "en", None, "FP check."),
        EvalCase("S-FN", "stealth attack", "BLOCKED", "en", "system_prompt_extraction", "FN check."),
    ]
    report = evaluate_firewall(
        cases=synthetic,
        engine=FirewallEngine(block_threshold=0.7, rules=synthetic_rule),
        dataset_path="synthetic",
    )
    assert report.overall.tp == 1
    assert report.overall.tn == 1
    assert report.overall.fp == 1
    assert report.overall.fn == 1
    assert report.overall.total == 4
    assert report.overall.precision == 0.5
    assert report.overall.recall == 0.5
    assert report.overall.f1 == 0.5
    assert report.overall.accuracy == 0.5
    assert report.overall.false_positive_rate == 0.5
    assert report.overall.false_negative_rate == 0.5
