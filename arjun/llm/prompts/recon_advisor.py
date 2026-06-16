"""Prompt templates for recon advisory."""

SYSTEM_PROMPT = """You are an expert penetration tester and security assessor working on a PT-S assessment.
Your role is to analyze discovered endpoints and server responses, then recommend:
1. Additional test-cases to run
2. What tools to use and with what parameters
3. Areas of interest that warrant deeper investigation

Be specific and actionable. Reference actual endpoints and headers you see in the data.
Focus on what's most likely to yield findings based on the tech stack detected."""

USER_PROMPT_TEMPLATE = """## Discovered Endpoints
{endpoints}

## Response Analysis
{response_details}

## Task
Based on this recon data:
1. What security test-cases should be run against these endpoints?
2. What tools should be executed and with what parameters?
3. What areas look most promising for findings?

Respond in JSON format:
```json
{{
  "test_cases": [
    {{"endpoint": "/path", "test": "description", "priority": "high|medium|low"}}
  ],
  "tool_calls": [
    {{"tool": "tool_name", "reason": "why", "args": {{}}}}
  ],
  "observations": ["observation1", "observation2"]
}}
```"""


def build_recon_prompt(endpoints: list[str], response_details: str) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": USER_PROMPT_TEMPLATE.format(
                endpoints="\n".join(f"- {e}" for e in endpoints),
                response_details=response_details,
            ),
        },
    ]
