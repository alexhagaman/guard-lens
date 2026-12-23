"""Compare guard-lens regex v2 vs. urchade/gliner_multi_pii-v1 vs. combined.

Usage (500-doc sample first for fast iteration on Mac CPU/MPS):
    uvx --with gliner --with torch python3 -m scripts.benchmark_ner_compare \
        --input data/nemotron_pii_healthcare.jsonl \
        --limit 500 \
        --out data/ner_compare_500.json
"""

from __future__ import annotations

import argparse
import ast
from collections import defaultdict
import json
from pathlib import Path
import time
from typing import Any

from scripts.guard_scan import scan_text

GLINER_MODEL = "urchade/gliner_multi_pii-v1"
GLINER_LABELS = [
    "person",
    "date of birth",
    "date",
    "time",
    "gender",
    "medical record number",
    "health insurance id number",
    "email",
    "phone number",
    "street address",
    "occupation",
    "blood type",
    "social security number",
]

CLINICAL_ROLE_STOPWORDS = {
    "patient",
    "patients",
    "physician",
    "doctor",
    "nurse",
    "clinician",
    "provider",
    "surgeon",
    "therapist",
    "practitioner",
    "radiologist",
    "healthcare professional",
    "medical professional",
}


def filter_role_nouns(
    text: str, spans: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Drop generic clinical role nouns flagged as person/occupation."""
    kept: list[dict[str, Any]] = []
    for s in spans:
        if s["label"] in {"person", "occupation"}:
            val = text[s["start"] : s["end"]].strip().lower()
            if val in CLINICAL_ROLE_STOPWORDS:
                continue
        kept.append(s)
    return kept


def overlaps(a: dict[str, Any], b: dict[str, Any]) -> bool:
    return a["start"] < b["end"] and b["start"] < a["end"]


def safe_div(num: float, den: float) -> float:
    return num / den if den else 0.0


def regex_spans(text: str) -> list[dict[str, Any]]:
    return [
        {"start": f["start"], "end": f["end"], "label": f["id"]}
        for f in scan_text(text)["findings"]
    ]


def dedupe_spans(spans: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge overlapping spans when combining regex + NER to avoid double-counting."""
    if not spans:
        return []
    ordered = sorted(spans, key=lambda s: (s["start"], -(s["end"] - s["start"])))
    merged: list[dict[str, Any]] = [ordered[0].copy()]
    for s in ordered[1:]:
        prev = merged[-1]
        if s["start"] < prev["end"]:
            prev["end"] = max(prev["end"], s["end"])
        else:
            merged.append(s.copy())
    return merged


def score_system(
    records: list[dict[str, Any]],
    preds_by_doc: list[list[dict[str, Any]]],
    elapsed_s: float,
) -> dict[str, Any]:
    pred_total = 0
    pred_tp = 0
    gold_by_label: dict[str, int] = defaultdict(int)
    hit_by_label: dict[str, int] = defaultdict(int)
    sample_fps: list[str] = []

    for row, preds in zip(records, preds_by_doc):
        text = row["text"]
        gold = row["spans"]
        if isinstance(gold, str):
            gold = ast.literal_eval(gold)

        for g in gold:
            gold_by_label[g["label"]] += 1
            if any(overlaps(g, p) for p in preds):
                hit_by_label[g["label"]] += 1

        for p in preds:
            pred_total += 1
            if any(overlaps(p, g) for g in gold):
                pred_tp += 1
            elif len(sample_fps) < 10:
                snippet = text[p["start"] : p["end"]].replace("\n", " ")
                sample_fps.append(f"{p.get('label', '?')}: {snippet!r}")

    all_gold = sum(gold_by_label.values())
    all_hit = sum(hit_by_label.values())
    precision = safe_div(pred_tp, pred_total)
    recall = safe_div(all_hit, all_gold)
    f1 = safe_div(2 * precision * recall, precision + recall)

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "ms_per_doc": round((elapsed_s * 1000.0) / max(len(records), 1), 2),
        "by_label": {
            k: round(safe_div(hit_by_label[k], v), 4)
            for k, v in sorted(gold_by_label.items(), key=lambda kv: -kv[1])[:12]
        },
        "sample_false_positives": sample_fps,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--limit", type=int, default=500, help="0 = all records")
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    from gliner import GLiNER

    records = [
        json.loads(line)
        for line in args.input.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if args.limit > 0:
        records = records[: args.limit]

    t0 = time.perf_counter()
    rx_preds = [regex_spans(r["text"]) for r in records]
    rx_time = time.perf_counter() - t0

    print(f"Loading {GLINER_MODEL}...")
    model = GLiNER.from_pretrained(GLINER_MODEL)

    t1 = time.perf_counter()
    ner_preds: list[list[dict[str, Any]]] = []
    for i, r in enumerate(records, start=1):
        ents = model.predict_entities(
            r["text"], GLINER_LABELS, threshold=args.threshold
        )
        ner_preds.append(
            [{"start": e["start"], "end": e["end"], "label": e["label"]} for e in ents]
        )
        if i % 100 == 0:
            print(f"  GLiNER processed {i}/{len(records)} docs...")
    ner_time = time.perf_counter() - t1
    ner_filtered_preds = [
        filter_role_nouns(r["text"], preds)
        for r, preds in zip(records, ner_preds)
    ]
    combo_preds = [
        dedupe_spans(a + b) for a, b in zip(rx_preds, ner_filtered_preds)
    ]

    results = {
        "docs": len(records),
        "model": GLINER_MODEL,
        "threshold": args.threshold,
        "regex_v2": score_system(records, rx_preds, rx_time),
        "gliner_unfiltered": score_system(records, ner_preds, ner_time),
        "gliner_filtered": score_system(records, ner_filtered_preds, ner_time),
        "regex_plus_gliner_filtered": score_system(
            records, combo_preds, rx_time + ner_time
        ),
    }

    print(f"\n=== Results on {len(records)} Healthcare docs (taxonomy-aligned) ===")
    print("| Pipeline | Precision | Recall | F1 | ms/doc |")
    print("| :--- | ---: | ---: | ---: | ---: |")
    for key, label in [
        ("regex_v2", "`guard-lens` regex v2"),
        ("gliner_unfiltered", "GLiNER (+gender/+time, unfiltered)"),
        ("gliner_filtered", "GLiNER (+gender/+time, role-filtered)"),
        ("regex_plus_gliner_filtered", "Regex v2 + GLiNER filtered (merged)"),
    ]:
        m = results[key]
        print(
            f"| {label} | {m['precision']:.1%} | {m['recall']:.1%} "
            f"| {m['f1']:.1%} | {m['ms_per_doc']:.2f} |"
        )

    print("\nGLiNER (filtered) sample false positives:")
    for fp in results["gliner_filtered"]["sample_false_positives"]:
        print(f"  - {fp}")

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
