mkdir -p data
uvx --with datasets python3 - << 'EOF'
import json
from datasets import load_dataset

ds = load_dataset("nvidia/Nemotron-PII", split="test")

#domains = Counter(row.get("domain") for row in ds)
#print("All domains:", domains)

count = 0
with open("data/nemotron_pii_healthcare.jsonl", "w", encoding="utf-8") as f:
    for row in ds:
        domain = (row.get("domain") or "").lower()
        if "health" in domain or "medical" in domain:
            f.write(json.dumps({
                "uid": row["uid"],
                "document_type": row["document_type"],
                "document_format": row["document_format"],
                "locale": row["locale"],
                "text": row["text"],
                "spans": row["spans"],
            }) + "\n")
            count += 1
print(f"Wrote {count} Healthcare test records to data/nemotron_pii_healthcare.jsonl")
EOF
