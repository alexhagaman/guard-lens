const BASE_RULES = [
{
    id: "DATE_OF_BIRTH",
    category: "PII/Secret",
    severity: "HIGH",
    regex:
      /\b(?:date\s+of\s+birth|birth\s*date|d\.?o\.?b\.?|born(?:\s+on)?)[\s:=*,|–—-]+(?:is\s+)?(\d{4}-\d{2}-\d{2}|(?:0?[1-9]|1[0-2])[/-](?:0?[1-9]|[12]\d|3[01])[/-](?:\d{4}|\d{2})|(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},?\s+\d{4})\b/gi,
    tag: "[REDACTED:DATE_OF_BIRTH]",
  },
  {
    id: "MRN",
    category: "PII/Secret",
    severity: "HIGH",
    regex:
      /\b(?:medical\s+record\s+(?:number|num|no\.?|id|#)|mrn)[\s:=*,|–—-]+(?:is\s+)?([A-Z0-9][A-Z0-9-]{4,20})\b/gi,
    tag: "[REDACTED:MRN]",
  },
  {
    id: "HEALTH_PLAN_ID",
    category: "PII/Secret",
    severity: "HIGH",
    regex:
      /\b(?:health\s+plan\s+beneficiary\s+(?:number|no\.?|id|#)|beneficiary\s+(?:number|id))[\s:=*,|–—-]+(?:is\s+)?([A-Z0-9][A-Z0-9-]{3,20}(?:\s+[A-Z0-9]{2,4}){0,3})(?=\s*[.,;|\n*]|\s{2,}|$)/gi,
    tag: "[REDACTED:HEALTH_PLAN_ID]",
  },
  {
    id: "PHONE_CONTEXT",
    category: "PII/Secret",
    severity: "MED",
    regex:
      /\b(?:phone(?:\s+number)?|tel(?:ephone)?|fax|call|reached\s+at|contact\s+us\s+at)[\s:=*,|–—-]+(?:at\s+|is\s+)?(\+?\d[\d\s().-]{6,18}\d)\b/gi,
    tag: "[REDACTED:PHONE]",
  },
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
