"""Benchmark guard-lens against the nvidia/Nemotron-PII Healthcare subset.

Usage:
    python3 scripts/benchmark_nemotron_pii.py \
        --input data/nemotron_pii_healthcare.jsonl \
        --out data/nemotron_pii_results.json
"""

from __future__ import annotations

import ast
import argparse
from collections import defaultdict
import json
from pathlib import Path
from typing import Any

# Regex-tractable PHI/PII labels (adjust to match labels emitted by guard_scan.py)
TARGET_REGEX_LABELS = {
    "ssn",
    "email",
    "phone_number",
    "fax_number",
    "date_of_birth",
    "medical_record_number",
    "health_plan_beneficiary_number",
    "account_number",
    "credit_debit_card",
    "ipv4",
    "url",
}


def detect_spans(text: str) -> list[dict[str, Any]]:
    """Delegate directly to guard_scan.scan_text()."""
    from scripts.guard_scan import scan_text

    return [
        {"start": f["start"], "end": f["end"], "label": f["id"]}
        for f in scan_text(text)["findings"]
    ]


def overlaps(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """True when two character spans share at least one character."""
    return a["start"] < b["end"] and b["start"] < a["end"]


def safe_div(num: int | float, den: int | float) -> float:
    return num / den if den else 0.0


def evaluate(records: list[dict[str, Any]]) -> dict[str, Any]:
    gold_by_label: dict[str, int] = defaultdict(int)
    hit_by_label: dict[str, int] = defaultdict(int)
    pred_total = 0
    pred_tp = 0
    doc_has_pii = 0
    doc_flagged = 0
    doc_tp = 0
    format_stats: dict[str, dict[str, int]] = defaultdict(
        lambda: {"gold": 0, "hit": 0}
    )

    for row in records:
        text = row["text"]
        gold_spans = row.get("spans", [])
        if isinstance(gold_spans, str):
            gold_spans = ast.literal_eval(gold_spans)
        pred_spans = detect_spans(text)
        doc_fmt = row.get("document_format", "unknown")

        if gold_spans:
            doc_has_pii += 1
        if pred_spans:
            doc_flagged += 1
        if gold_spans and pred_spans:
            doc_tp += 1

        # Label-agnostic overlap checks measure redaction coverage cleanly
        for g in gold_spans:
            label = g["label"]
            gold_by_label[label] += 1
            format_stats[doc_fmt]["gold"] += 1
            if any(overlaps(g, p) for p in pred_spans):
                hit_by_label[label] += 1
                format_stats[doc_fmt]["hit"] += 1

        for p in pred_spans:
            pred_total += 1
            if any(overlaps(p, g) for g in gold_spans):
                pred_tp += 1

    all_gold = sum(gold_by_label.values())
    all_hit = sum(hit_by_label.values())
    in_scope_gold = sum(
        v for k, v in gold_by_label.items() if k in TARGET_REGEX_LABELS
    )
    in_scope_hit = sum(
        v for k, v in hit_by_label.items() if k in TARGET_REGEX_LABELS
    )

    precision = safe_div(pred_tp, pred_total)
    recall = safe_div(all_hit, all_gold)
    f1 = safe_div(2 * precision * recall, precision + recall)

    label_rows = [
        {
            "label": label,
            "in_regex_scope": label in TARGET_REGEX_LABELS,
            "gold": count,
            "recalled": hit_by_label[label],
            "recall": round(safe_div(hit_by_label[label], count), 4),
        }
        for label, count in sorted(
            gold_by_label.items(), key=lambda kv: (-kv[1], kv[0])
        )
    ]

    return {
        "docs": len(records),
        "doc_flag_recall": round(safe_div(doc_tp, doc_has_pii), 4),
        "doc_flag_precision": round(safe_div(doc_tp, doc_flagged), 4),
        "span_precision_any_phi": round(precision, 4),
        "span_recall_all_labels": round(recall, 4),
        "span_f1_all_labels": round(f1, 4),
        "span_recall_regex_scope": round(safe_div(in_scope_hit, in_scope_gold), 4),
        "by_format": {
            fmt: {
                "gold": vals["gold"],
                "recalled": vals["hit"],
                "recall": round(safe_div(vals["hit"], vals["gold"]), 4),
            }
            for fmt, vals in sorted(format_stats.items())
        },
        "by_label": label_rows,
    }


def print_summary(metrics: dict[str, Any]) -> None:
    print(f"Docs evaluated: {metrics['docs']}")
    print(f"Span precision (any overlap): {metrics['span_precision_any_phi']:.1%}")
    print(f"Span recall (all labels):     {metrics['span_recall_all_labels']:.1%}")
    print(f"Span recall (regex scope):    {metrics['span_recall_regex_scope']:.1%}")
    print(f"Span F1 (all labels):         {metrics['span_f1_all_labels']:.1%}")
    print("\nTop 10 labels by volume:")
    print("| Label | Regex Scope | Gold | Recalled | Recall |")
    print("| :--- | :--- | ---: | ---: | ---: |")
    for row in metrics["by_label"][:10]:
        scope = "Yes" if row["in_regex_scope"] else "No"
        print(
            f"| `{row['label']}` | {scope} | {row['gold']} "
            f"| {row['recalled']} | {row['recall']:.1%} |"
        )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    records = [
        json.loads(line)
        for line in args.input.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    metrics = evaluate(records)
    print_summary(metrics)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
