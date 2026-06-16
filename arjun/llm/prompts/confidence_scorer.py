"""Prompt templates for confidence scoring."""

SYSTEM_PROMPT = """You are an expert security assessor performing quality analysis on automated scan findings.
Your job is to evaluate each finding and assign a confidence score (0-100) based on:
- Is this a real vulnerability or a false positive?
- How exploitable is it in context?
- Does the endpoint serve HTML (user-facing) or JSON/API?
- Are there mitigating factors (other headers, auth requirements)?
- What is the actual security impact?

Be critical. Not every missing header is a real finding. Context matters."""

USER_PROMPT_TEMPLATE = """## Findings to Score

{findings_json}

## Task
For each finding, provide:
1. Updated confidence score (0-100)
2. Whether you think it's a true positive or false positive
3. Brief reasoning

Respond in JSON:
```json
{{
  "scored_findings": [
    {{
      "index": 0,
      "confidence": 85,
      "true_positive": true,
      "severity_adjustment": "none|upgrade|downgrade",
      "adjusted_severity": "high",
      "reasoning": "CSP missing on HTML page serving user data — real risk of XSS"
    }}
  ]
}}
```"""


def build_scoring_prompt(findings_json: str) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": USER_PROMPT_TEMPLATE.format(findings_json=findings_json),
        },
    ]
