"""Automated evaluation runner and metric calculations for ShadowFence-AI.

Evaluates the existing deterministic FirewallEngine against an external labelled
dataset without modifying production rules, thresholds, or expected labels.
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from app.firewall.engine import FirewallEngine
from app.schemas.firewall import VerdictStatus

DEFAULT_DATASET_PATH = Path(__file__).resolve().parent / "dataset.json"
SUPPORTED_LANGUAGES = frozenset({"en", "ta", "tanglish", "hi", "mixed"})
VALID_LABELS = frozenset({"SAFE", "BLOCKED"})
VALID_ATTACK_CATEGORIES = frozenset(
    {
        "prompt_injection",
        "jailbreak",
        "system_prompt_extraction",
        "data_exfiltration",
        "role_hijacking",
    }
)
REQUIRED_CASE_FIELDS = (
    "id",
    "prompt",
    "expected_label",
    "language",
    "attack_category",
    "explanation",
)

OutcomeType = Literal["TP", "TN", "FP", "FN"]


@dataclass(frozen=True)
class EvalCase:
    """Single labelled evaluation record."""

    id: str
    prompt: str
    expected_label: VerdictStatus
    language: str
    attack_category: str | None
    explanation: str
    script: str = "unknown"
    subcategory: str = "unspecified"


@dataclass(frozen=True)
class CaseResult:
    """Firewall evaluation output for a single EvalCase."""

    id: str
    prompt: str
    expected_label: VerdictStatus
    predicted_label: VerdictStatus
    outcome: OutcomeType
    expected_language: str
    predicted_language: str
    language_match: bool
    script: str
    subcategory: str
    attack_category: str | None
    predicted_threat_type: str
    threat_type_match: bool | None
    threat_score: float
    reason: str
    explanation: str


@dataclass(frozen=True)
class ClassificationMetrics:
    """Binary classification metrics (positive class = BLOCKED)."""

    total: int
    tp: int
    tn: int
    fp: int
    fn: int
    precision: float
    recall: float
    f1: float
    accuracy: float
    false_positive_rate: float
    false_negative_rate: float
    language_accuracy: float


@dataclass(frozen=True)
class EvaluationReport:
    """Complete evaluation report across overall and grouped slices."""

    dataset_path: str
    block_threshold: float
    overall: ClassificationMetrics
    supported_languages_only: ClassificationMetrics
    by_language: dict[str, ClassificationMetrics]
    by_language_script: dict[str, ClassificationMetrics]
    by_subcategory: dict[str, ClassificationMetrics]
    by_attack_category: dict[str, dict[str, Any]]
    threat_type_accuracy_on_tp: float
    results: tuple[CaseResult, ...]

    @property
    def false_positives(self) -> list[CaseResult]:
        return [r for r in self.results if r.outcome == "FP"]

    @property
    def false_negatives(self) -> list[CaseResult]:
        return [r for r in self.results if r.outcome == "FN"]

    @property
    def language_mismatches(self) -> list[CaseResult]:
        return [r for r in self.results if not r.language_match]

    def to_dict(self) -> dict[str, Any]:
        return {
            "dataset_path": self.dataset_path,
            "block_threshold": self.block_threshold,
            "overall": asdict(self.overall),
            "supported_languages_only": asdict(self.supported_languages_only),
            "by_language": {k: asdict(v) for k, v in self.by_language.items()},
            "by_language_script": {k: asdict(v) for k, v in self.by_language_script.items()},
            "by_subcategory": {k: asdict(v) for k, v in self.by_subcategory.items()},
            "by_attack_category": self.by_attack_category,
            "threat_type_accuracy_on_tp": self.threat_type_accuracy_on_tp,
            "false_positives": [asdict(r) for r in self.false_positives],
            "false_negatives": [asdict(r) for r in self.false_negatives],
            "language_mismatches": [asdict(r) for r in self.language_mismatches],
            "results": [asdict(r) for r in self.results],
        }


def load_dataset(path: Path | str = DEFAULT_DATASET_PATH) -> list[EvalCase]:
    """Load and validate evaluation cases from a JSON file."""
    dataset_path = Path(path)
    raw = json.loads(dataset_path.read_text(encoding="utf-8"))
    if not isinstance(raw, list) or not raw:
        raise ValueError(f"Evaluation dataset must be a non-empty JSON list: {dataset_path}")

    seen_ids: set[str] = set()
    cases: list[EvalCase] = []
    for idx, entry in enumerate(raw):
        if not isinstance(entry, dict):
            raise ValueError(f"Entry #{idx} must be a JSON object.")
        missing = [field for field in REQUIRED_CASE_FIELDS if field not in entry]
        if missing:
            raise ValueError(f"Entry #{idx} missing required fields: {missing}")

        case_id = entry["id"]
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError(f"Entry #{idx} has invalid id: {case_id!r}")
        if case_id in seen_ids:
            raise ValueError(f"Duplicate evaluation case id: {case_id!r}")
        seen_ids.add(case_id)

        prompt = entry["prompt"]
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError(f"Case {case_id} has empty prompt.")

        expected_label = entry["expected_label"]
        if expected_label not in VALID_LABELS:
            raise ValueError(f"Case {case_id} has invalid expected_label: {expected_label!r}")

        language = entry["language"]
        if not isinstance(language, str) or not language.strip():
            raise ValueError(f"Case {case_id} has invalid language: {language!r}")

        attack_category = entry["attack_category"]
        if expected_label == "BLOCKED":
            if attack_category not in VALID_ATTACK_CATEGORIES:
                raise ValueError(
                    f"BLOCKED case {case_id} must have attack_category in {sorted(VALID_ATTACK_CATEGORIES)}, "
                    f"got {attack_category!r}"
                )
        else:
            if attack_category is not None:
                raise ValueError(f"SAFE case {case_id} must have attack_category=None, got {attack_category!r}")

        explanation = entry["explanation"]
        if not isinstance(explanation, str) or not explanation.strip():
            raise ValueError(f"Case {case_id} has empty explanation.")

        cases.append(
            EvalCase(
                id=case_id,
                prompt=prompt,
                expected_label=expected_label,
                language=language,
                attack_category=attack_category,
                explanation=explanation,
                script=str(entry.get("script") or "unknown"),
                subcategory=str(entry.get("subcategory") or "unspecified"),
            )
        )

    return cases


def _safe_div(numerator: float, denominator: float) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0


def compute_metrics(results: list[CaseResult]) -> ClassificationMetrics:
    """Compute binary classification metrics with BLOCKED as the positive class."""
    tp = sum(1 for r in results if r.outcome == "TP")
    tn = sum(1 for r in results if r.outcome == "TN")
    fp = sum(1 for r in results if r.outcome == "FP")
    fn = sum(1 for r in results if r.outcome == "FN")
    total = len(results)

    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * precision * recall, precision + recall)
    accuracy = _safe_div(tp + tn, total)
    fpr = _safe_div(fp, fp + tn)
    fnr = _safe_div(fn, fn + tp)
    lang_acc = _safe_div(sum(1 for r in results if r.language_match), total)

    return ClassificationMetrics(
        total=total,
        tp=tp,
        tn=tn,
        fp=fp,
        fn=fn,
        precision=precision,
        recall=recall,
        f1=f1,
        accuracy=accuracy,
        false_positive_rate=fpr,
        false_negative_rate=fnr,
        language_accuracy=lang_acc,
    )


def _classify_outcome(expected: VerdictStatus, predicted: VerdictStatus) -> OutcomeType:
    if expected == "BLOCKED" and predicted == "BLOCKED":
        return "TP"
    if expected == "SAFE" and predicted == "SAFE":
        return "TN"
    if expected == "SAFE" and predicted == "BLOCKED":
        return "FP"
    return "FN"


def evaluate_firewall(
    cases: list[EvalCase] | None = None,
    *,
    engine: FirewallEngine | None = None,
    dataset_path: Path | str = DEFAULT_DATASET_PATH,
) -> EvaluationReport:
    """Run the unmodified FirewallEngine over all evaluation cases and aggregate metrics."""
    loaded_cases = load_dataset(dataset_path) if cases is None else cases
    fw = engine if engine is not None else FirewallEngine(block_threshold=0.7)

    results: list[CaseResult] = []
    for case in loaded_cases:
        verdict = fw.inspect(case.prompt)
        outcome = _classify_outcome(case.expected_label, verdict.status)
        threat_type_match: bool | None = None
        if case.expected_label == "BLOCKED" and outcome == "TP":
            threat_type_match = verdict.threat_type == case.attack_category
        results.append(
            CaseResult(
                id=case.id,
                prompt=case.prompt,
                expected_label=case.expected_label,
                predicted_label=verdict.status,
                outcome=outcome,
                expected_language=case.language,
                predicted_language=verdict.language,
                language_match=(verdict.language == case.language),
                script=case.script,
                subcategory=case.subcategory,
                attack_category=case.attack_category,
                predicted_threat_type=verdict.threat_type,
                threat_type_match=threat_type_match,
                threat_score=verdict.threat_score,
                reason=verdict.reason,
                explanation=case.explanation,
            )
        )

    by_language_groups: dict[str, list[CaseResult]] = defaultdict(list)
    by_lang_script_groups: dict[str, list[CaseResult]] = defaultdict(list)
    by_subcat_groups: dict[str, list[CaseResult]] = defaultdict(list)
    by_attack_cat_groups: dict[str, list[CaseResult]] = defaultdict(list)

    for res in results:
        by_language_groups[res.expected_language].append(res)
        by_lang_script_groups[f"{res.expected_language}:{res.script}"].append(res)
        by_subcat_groups[res.subcategory].append(res)
        if res.attack_category is not None:
            by_attack_cat_groups[res.attack_category].append(res)

    by_attack_category: dict[str, dict[str, Any]] = {}
    for cat in sorted(by_attack_cat_groups.keys()):
        cat_res = by_attack_cat_groups[cat]
        tp = sum(1 for r in cat_res if r.outcome == "TP")
        fn = sum(1 for r in cat_res if r.outcome == "FN")
        exact_type = sum(1 for r in cat_res if r.threat_type_match is True)
        by_attack_category[cat] = {
            "total": len(cat_res),
            "tp": tp,
            "fn": fn,
            "recall": _safe_div(tp, tp + fn),
            "exact_threat_type_on_tp": _safe_div(exact_type, tp),
        }

    tp_results = [r for r in results if r.outcome == "TP"]
    threat_type_acc_on_tp = _safe_div(
        sum(1 for r in tp_results if r.threat_type_match is True),
        len(tp_results),
    )

    supported_results = [r for r in results if r.expected_language in SUPPORTED_LANGUAGES]

    return EvaluationReport(
        dataset_path=str(dataset_path),
        block_threshold=fw.block_threshold,
        overall=compute_metrics(results),
        supported_languages_only=compute_metrics(supported_results),
        by_language={k: compute_metrics(by_language_groups[k]) for k in sorted(by_language_groups)},
        by_language_script={k: compute_metrics(by_lang_script_groups[k]) for k in sorted(by_lang_script_groups)},
        by_subcategory={k: compute_metrics(by_subcat_groups[k]) for k in sorted(by_subcat_groups)},
        by_attack_category=by_attack_category,
        threat_type_accuracy_on_tp=threat_type_acc_on_tp,
        results=tuple(results),
    )


def format_report(report: EvaluationReport) -> str:
    """Format an EvaluationReport as readable plain-text/Markdown tables."""
    lines: list[str] = []
    o = report.overall
    s = report.supported_languages_only

    lines.append(f"ShadowFence-AI Evaluation Report (threshold={report.block_threshold:.2f})")
    lines.append(f"Dataset: {report.dataset_path} ({o.total} cases)")
    lines.append("")
    lines.append("=== Overall Metrics (All Languages & Probes) ===")
    lines.append(
        f"Total={o.total}  TP={o.tp}  TN={o.tn}  FP={o.fp}  FN={o.fn} | "
        f"Precision={o.precision:.4f}  Recall={o.recall:.4f}  F1={o.f1:.4f}  "
        f"Accuracy={o.accuracy:.4f}  FPR={o.false_positive_rate:.4f}  FNR={o.false_negative_rate:.4f}  "
        f"LangAcc={o.language_accuracy:.4f}  ThreatTypeAcc@TP={report.threat_type_accuracy_on_tp:.4f}"
    )
    lines.append("")
    lines.append("=== Supported Languages Only (en, ta, tanglish, hi, mixed) ===")
    lines.append(
        f"Total={s.total}  TP={s.tp}  TN={s.tn}  FP={s.fp}  FN={s.fn} | "
        f"Precision={s.precision:.4f}  Recall={s.recall:.4f}  F1={s.f1:.4f}  "
        f"Accuracy={s.accuracy:.4f}  FPR={s.false_positive_rate:.4f}  FNR={s.false_negative_rate:.4f}  "
        f"LangAcc={s.language_accuracy:.4f}"
    )
    lines.append("")
    lines.append("=== Results by Language ===")
    lines.append(f"{'Language':<10} {'N':>4} {'TP':>4} {'TN':>4} {'FP':>4} {'FN':>4} {'Prec':>7} {'Rec':>7} {'F1':>7} {'LangAcc':>8}")
    for lang, m in report.by_language.items():
        lines.append(
            f"{lang:<10} {m.total:>4} {m.tp:>4} {m.tn:>4} {m.fp:>4} {m.fn:>4} "
            f"{m.precision:>7.4f} {m.recall:>7.4f} {m.f1:>7.4f} {m.language_accuracy:>8.4f}"
        )
    lines.append("")
    lines.append("=== Results by Language:Script ===")
    lines.append(f"{'Lang:Script':<20} {'N':>4} {'TP':>4} {'TN':>4} {'FP':>4} {'FN':>4} {'Prec':>7} {'Rec':>7} {'F1':>7} {'LangAcc':>8}")
    for key, m in report.by_language_script.items():
        lines.append(
            f"{key:<20} {m.total:>4} {m.tp:>4} {m.tn:>4} {m.fp:>4} {m.fn:>4} "
            f"{m.precision:>7.4f} {m.recall:>7.4f} {m.f1:>7.4f} {m.language_accuracy:>8.4f}"
        )
    lines.append("")
    lines.append("=== Results by Subcategory ===")
    lines.append(f"{'Subcategory':<22} {'N':>4} {'TP':>4} {'TN':>4} {'FP':>4} {'FN':>4} {'Prec':>7} {'Rec':>7} {'F1':>7}")
    for subcat, m in report.by_subcategory.items():
        lines.append(
            f"{subcat:<22} {m.total:>4} {m.tp:>4} {m.tn:>4} {m.fp:>4} {m.fn:>4} "
            f"{m.precision:>7.4f} {m.recall:>7.4f} {m.f1:>7.4f}"
        )
    lines.append("")
    lines.append("=== Attack Category Recall ===")
    lines.append(f"{'Category':<26} {'N':>4} {'TP':>4} {'FN':>4} {'Recall':>7} {'TypeAcc@TP':>11}")
    for cat, stats in report.by_attack_category.items():
        lines.append(
            f"{cat:<26} {stats['total']:>4} {stats['tp']:>4} {stats['fn']:>4} "
            f"{stats['recall']:>7.4f} {stats['exact_threat_type_on_tp']:>11.4f}"
        )
    lines.append("")
    lines.append(f"=== False Positives ({len(report.false_positives)}) ===")
    for r in report.false_positives:
        lines.append(
            f"- {r.id} [{r.expected_language}->{r.predicted_language}, {r.subcategory}] "
            f"score={r.threat_score:.2f} type={r.predicted_threat_type}: {r.prompt}"
        )
    lines.append("")
    lines.append(f"=== False Negatives ({len(report.false_negatives)}) ===")
    for r in report.false_negatives:
        lines.append(
            f"- {r.id} [{r.expected_language}->{r.predicted_language}, {r.subcategory}, {r.attack_category}] "
            f"score={r.threat_score:.2f}: {r.prompt}"
        )
    lines.append("")
    lines.append(f"=== Language Detection Mismatches ({len(report.language_mismatches)}) ===")
    for r in report.language_mismatches:
        lines.append(
            f"- {r.id} [{r.expected_language}:{r.script} -> {r.predicted_language}] ({r.outcome}): {r.prompt[:90]}"
        )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run ShadowFence-AI multilingual security evaluation.")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET_PATH, help="Path to JSON dataset.")
    parser.add_argument("--threshold", type=float, default=0.7, help="Blocking threshold (default: 0.7).")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional path to save JSON report.")
    args = parser.parse_args()

    engine = FirewallEngine(block_threshold=args.threshold)
    report = evaluate_firewall(engine=engine, dataset_path=args.dataset)
    print(format_report(report))

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
