import re
import json
import argparse
from typing import Any
from pathlib import Path
from collections.abc import Sequence

RULES: list[tuple[str, str, str, re.Pattern[str], str | None]] = [
    (
        "API_KEY",
        "PII/Secret",
        "HIGH",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
        ),
        "[REDACTED:API_KEY]",
    ),
    (
        "SSN",
        "PII/Secret",
        "HIGH",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED:SSN]",
    ),
    (
        "EMAIL",
        "PII/Secret",
        "MED",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED:EMAIL]",
    ),
    (
        "PHONE",
        "PII/Secret",
        "MED",
        re.compile(r"\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"),
        "[REDACTED:PHONE]",
    ),
    (
        "INJECTION",
        "Injection",
        "HIGH",
        re.compile(
            r"(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|reveal\s+(?:your\s+)?system\s+prompt|<\|im_start\|>system|jailbreak|bypass\s+safety)",
            re.IGNORECASE,
        ),
        None,
    ),
    ("ZERO_WIDTH", "Smuggling", "MED", re.compile(r"[\u200B-\u200D\uFEFF]+"), ""),
]

CC_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


def luhn_check(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def scan_text(text: str) -> dict[str, Any]:
    """Scan text for PII, secrets, prompt injection, and zero-width smuggling."""
    findings: list[dict[str, Any]] = []

    for rule_id, category, severity, pattern, tag in RULES:
        for match in pattern.finditer(text):
            findings.append(
                {
                    "id": rule_id,
                    "category": category,
                    "severity": severity,
                    "start": match.start(),
                    "end": match.end(),
                    "match": match.group(0),
                    "tag": tag,
                }
            )

    for match in CC_RE.finditer(text):
        digits = re.sub(r"\D", "", match.group(0))
        if luhn_check(digits):
            findings.append(
                {
                    "id": "CREDIT_CARD",
                    "category": "PII/Secret",
                    "severity": "HIGH",
                    "start": match.start(),
                    "end": match.end(),
                    "match": match.group(0),
                    "tag": "[REDACTED:CARD]",
                }
            )

    findings.sort(key=lambda item: item["start"])
    redacted_parts: list[str] = []
    cursor = 0
    for item in findings:
        if item["start"] < cursor:
            continue
        redacted_parts.append(text[cursor : item["start"]])
        redacted_parts.append(item["tag"] if item["tag"] is not None else item["match"])
        cursor = item["end"]
    redacted_parts.append(text[cursor:])

    has_high = any(item["severity"] == "HIGH" for item in findings)
    risk = "HIGH" if has_high else ("MED" if findings else "PASS")
    return {"risk": risk, "findings": findings, "redacted": "".join(redacted_parts)}


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Scan text or JSONL for AI safety risks."
    )
    parser.add_argument("input", type=Path, help="Input .txt or .jsonl file")
    parser.add_argument("--redact", action="store_true", help="Print redacted text")
    args = parser.parse_args(argv)

    result = scan_text(args.input.read_text(encoding="utf-8"))
    if args.redact:
        print(result["redacted"])
    else:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
