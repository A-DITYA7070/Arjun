"""Prompt templates for manual test advisory."""

SYSTEM_PROMPT = """You are an expert penetration tester advising on manual testing for a PT-S assessment.
Based on the automated scan results, suggest manual tests that cannot be automated.
Focus on business logic, authorization, session management, and context-dependent vulnerabilities.
Each suggestion should include clear steps a pentester can follow."""

USER_PROMPT_TEMPLATE = """## Target Endpoints
{endpoints}

## Automated Findings So Far
{findings_summary}

## Task
Suggest manual test-cases that the pentester should perform. These should be tests
that CANNOT be effectively automated. For each test, provide:
- Title
- Category (business_logic, authorization, session, crypto, etc.)
- Priority (high/medium/low)
- Step-by-step instructions

Respond in JSON:
```json
{{
  "manual_tests": [
    {{
      "title": "Test privilege escalation via IDOR",
      "category": "authorization",
      "priority": "high",
      "steps": "1. Login as user A\\n2. Note the user ID in /api/users/123\\n3. Change to user B's ID\\n4. Check if data is returned"
    }}
  ]
}}
```"""


def build_manual_prompt(endpoints: list[str], findings_summary: str) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": USER_PROMPT_TEMPLATE.format(
                endpoints="\n".join(f"- {e}" for e in endpoints),
                findings_summary=findings_summary,
            ),
        },
    ]
