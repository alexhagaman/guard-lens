# guard-lens

![guard-lens preview](./preview.png)

Minimal, zero-backend browser workbench and Python CLI for PII redaction, prompt-injection detection, and unicode-smuggling checks.

## Live Demo

https://alexhagaman.github.io/guard-lens/

## Local Preview

```zsh
python3 -m http.server 8000
```
## Benchmark Notes — `nvidia/Nemotron-PII` (Healthcare)

Evaluated `guard-lens` on the `Healthcare` domain slice of
[`nvidia/Nemotron-PII`](https://huggingface.co/datasets/nvidia/Nemotron-PII)
(synthetic, CC BY 4.0, no real PHI) in two parts: a full **7,058-doc** deterministic
regex iteration (`v1 → v2`), and a **500-doc** out-of-distribution (OOD) ablation
against [`urchade/gliner_multi_pii-v1`](https://huggingface.co/urchade/gliner_multi_pii-v1)
(trained on `urchade/synthetic-pii-ner-mistral-v1`, zero Nemotron-PII leakage).

### 1. Deterministic Regex Iteration (7,058 Healthcare docs)

| Metric | v1 (Baseline) | v2 (Markdown + Context Anchors) | Delta |
| :--- | ---: | ---: | ---: |
| Span precision (any overlap) | 98.9% | **99.1%** | +0.2 pp |
| Span recall (regex-tractable scope) | 82.6%* | **88.9%** | +6.3 pp |
| Span recall (all labels) | 12.7% | **28.0%** | +15.3 pp |
| Span F1 (all labels) | 22.6% | **43.6%** | +21.0 pp |

*\*v1 regex-scope aggregate excluded `medical_record_number`, `health_plan_beneficiary_number`, and `phone_number`; v2 includes all five major structured labels.*

Error analysis showed markdown formatting (`**Date of Birth:**`, `| Date of Birth |`),
commas, and non-US/synthetic phone formats breaking naive separators. Adding flat,
context-anchored rules (`MRN`, `HEALTH_PLAN_ID`, `PHONE_CONTEXT`, updated `DATE_OF_BIRTH`)
recovered >12,000 PHI spans and fixed a ReDoS backtracking bug on padded markdown table cells
by flattening `(?:\s*[\s:=*,|–—-]\s*)+` to `[\s:=*,|–—-]+`.

### 2. OOD Hybrid Ablation: Regex v2 vs. GLiNER (500 Healthcare docs, Intel Mac CPU)

| Pipeline | Precision | Recall | F1 | ms/doc |
| :--- | ---: | ---: | ---: | ---: |
| `guard-lens` regex v2 | **99.4%** | 26.7% | 42.1% | **0.18** |
| GLiNER (11 labels, unfiltered) | 86.9% | 68.7% | 76.7% | 366.88 |
| GLiNER (+`gender`/`time`, unfiltered) | 85.0% | 73.7% | 78.9% | 372.63 |
| GLiNER (+`gender`/`time`, role-filtered) | 89.2% | 73.6% | 80.7% | 372.63 |
| **Regex v2 + GLiNER filtered (merged)** | **89.3%** | **74.7%** | **81.3%** | **372.81** |

**Per-label recall highlights (500-doc baseline run):**
- **Regex beat or tied GLiNER on structured IDs/contact info:** `health_plan_beneficiary_number`
  (**90.5%** regex vs. **89.3%** GLiNER → **98.3%** merged), `email` (**100.0%** vs. 98.2%),
  `phone_number` (**100.0%** vs. 99.0%), and `medical_record_number` (90.3% vs. 97.5% → **98.4%** merged).
- **GLiNER dominated contextual/free-text PHI:** `date_of_birth` (100.0%), `blood_type` (97.7%),
  `last_name` (90.1%), `date` (89.7%), `first_name` (83.9%).

**Key failure modes & production takeaways:**
1. **Role-noun filtering is a nearly free precision win:** Generic clinical nouns (`patient`,
   `physician`, `Radiologist`, `Healthcare Professional`) dominated initial GLiNER false positives;
   filtering them recovered **+4.2 pp precision** (`85.0% → 89.2%`) for **−0.1 pp recall**.
2. **Durations ≠ timestamps:** Adding `time` lifted recall **+5.0 pp** but triggered false positives
   on clinical dosing/follow-up durations (`4 hours`, `2 weeks`, `Daily`, `30 minutes`, `three months`).
3. **Architecture implication:** A layered pipeline earns its keep not just for raw recall, but for
   locking in **98–100% coverage on high-stakes structured IDs** at **0.18 ms/doc** and **99.4% precision**
   while routing contextual free text to NER (~2,071× slower on CPU) with domain-specific post-filtering.

*Published in-domain context (trained on Nemotron-PII, not apples-to-apples): `nvidia/gliner-PII`
reports 92% recall / 64% F1; `riggsmed/deid-LONGFORMER-NemPII` reports 97.74% F1 on an 80/20 split
of the 3,630-record Healthcare subset.*

Reproduce with `scripts/benchmark_nemotron_pii.py` and `scripts/benchmark_ner_compare.py`
(via `uvx`, keeping `guard-lens` zero-dependency; raw dataset excluded via `.gitignore`).