const BASE_RULES = [
  { id: "API_KEY", category: "PII/Secret", severity: "HIGH", regex: /\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/g, tag: "[REDACTED:API_KEY]" },
  { id: "SSN", category: "PII/Secret", severity: "HIGH", regex: /\b\d{3}-\d{2}-\d{4}\b/g, tag: "[REDACTED:SSN]" },
  { id: "EMAIL", category: "PII/Secret", severity: "MED", regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, tag: "[REDACTED:EMAIL]" },
  { id: "PHONE", category: "PII/Secret", severity: "MED", regex: /\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/g, tag: "[REDACTED:PHONE]" },
  {
    id: "INJECTION",
    category: "Injection",
    severity: "HIGH",
    regex: /(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|reveal\s+(?:your\s+)?system\s+prompt|<\|im_start\|>system|jailbreak|bypass\s+safety)/gi,
    tag: null,
  },
  { id: "ZERO_WIDTH", category: "Smuggling", severity: "MED", regex: /[\u200B-\u200D\uFEFF]+/g, tag: "" },
];

export function luhnCheck(digits) {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = Number(digits[i]);
    if (alt) { n *= 2; if (n > 9) n -= 9; }
    sum += n;
    alt = !alt;
  }
  return digits.length >= 13 && digits.length <= 19 && sum % 10 === 0;
}

export function scanText(text, customRules = []) {
  const findings = [];
  const allRules = [...BASE_RULES, ...customRules];

  for (const rule of allRules) {
    const flags = rule.regex.flags.includes("g") ? rule.regex.flags : `${rule.regex.flags}g`;
    const re = new RegExp(rule.regex.source, flags);
    let m;
    while ((m = re.exec(text)) !== null) {
      if (m[0].length === 0) { re.lastIndex += 1; continue; }
      findings.push({
        id: rule.id,
        category: rule.category,
        severity: rule.severity,
        start: m.index,
        end: m.index + m[0].length,
        match: m[0],
        tag: rule.tag,
      });
    }
  }

  const ccRe = /\b(?:\d[ -]*?){13,19}\b/g;
  let ccMatch;
  while ((ccMatch = ccRe.exec(text)) !== null) {
    const digits = ccMatch[0].replace(/\D/g, "");
    if (luhnCheck(digits)) {
      findings.push({
        id: "CREDIT_CARD",
        category: "PII/Secret",
        severity: "HIGH",
        start: ccMatch.index,
        end: ccMatch.index + ccMatch[0].length,
        match: ccMatch[0],
        tag: "[REDACTED:CARD]",
      });
    }
  }

  findings.sort((a, b) => a.start - b.start);

  let redacted = "";
  let cursor = 0;
  for (const f of findings) {
    if (f.start < cursor) continue;
    redacted += text.slice(cursor, f.start);
    redacted += f.tag !== null ? f.tag : f.match;
    cursor = f.end;
  }
  redacted += text.slice(cursor);

  const hasHigh = findings.some((f) => f.severity === "HIGH");
  const risk = hasHigh ? "HIGH" : findings.length > 0 ? "MED" : "PASS";
  return { findings, redacted, risk };
}
