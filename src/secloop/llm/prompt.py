"""Structured prompt construction for LLM-based test generation.

Addresses the key weakness identified in Challenge 1: existing LLM test
generators pass source text without structural context. SecLoop routes
CPG information (taint flows, vulnerability patterns, coverage gaps)
directly into the generation prompt.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from jinja2 import Template

if TYPE_CHECKING:
    from secloop.core.models import (
        CoverageData,
        TaintFlow,
        VulnerabilityClass,
    )

# ---------------------------------------------------------------------------
# Prompt templates
# ---------------------------------------------------------------------------

SECURITY_TEST_TEMPLATE = Template("""\
You are a security testing expert. Generate a comprehensive security test for the following function.

## Target Function
```{{ language }}
{{ source_code }}
```

## File: {{ file_path }}

{% if taint_flows %}
## Taint Analysis Results
The following taint flows were identified by static analysis:
{% for flow in taint_flows %}
- **{{ flow.vulnerability_class }}**: {{ flow.source_label }} ({{ flow.source_type }}) → {{ flow.sink_label }} ({{ flow.sink_type }})
  - Path length: {{ flow.path_length }}
  - Sanitized: {{ flow.is_sanitized }}
{% endfor %}
{% endif %}

{% if vulnerability_classes %}
## Target Vulnerability Classes
Focus testing on these vulnerability types:
{% for vc in vulnerability_classes %}
- {{ vc }}
{% endfor %}
{% endif %}

{% if coverage_gaps %}
## Coverage Gaps
The following lines are NOT covered by existing tests:
{{ coverage_gaps }}
Prioritize test inputs that exercise these uncovered paths.
{% endif %}

{% if structural_context %}
## Structural Context (from Code Property Graph)
{{ structural_context }}
{% endif %}

## Requirements
1. Generate test cases that specifically target the identified vulnerability patterns
2. Include security-specific assertions (not just behavioral success)
3. Test boundary conditions and edge cases for each taint flow
4. Include both positive (should-pass) and negative (should-reject) test cases
5. Add oracle assertions that verify security properties:
   - Input validation is enforced
   - Sanitization is applied before dangerous operations
   - Authentication/authorization checks are present where needed
   - Error messages do not leak sensitive information

Generate the test code in {{ language }}. Use the project's testing framework conventions.
""")

ORACLE_SYNTHESIS_TEMPLATE = Template("""\
Analyze the following function and generate security oracle assertions.

## Function
```{{ language }}
{{ source_code }}
```

{% if taint_flows %}
## Known Taint Flows
{% for flow in taint_flows %}
- {{ flow.vulnerability_class }}: {{ flow.source_label }} → {{ flow.sink_label }}
{% endfor %}
{% endif %}

## Task
Generate executable assertion statements that verify security properties of this function.
Each assertion should test one specific security property:
- Input validation (reject malicious input patterns)
- Output sanitization (dangerous characters are escaped/removed)
- Authorization enforcement (access control is checked)
- Information flow (sensitive data doesn't reach untrusted outputs)
- Error handling (failures don't expose internal state)

Return ONLY the assertion statements, one per line, as executable {{ language }} code.
""")


# ---------------------------------------------------------------------------
# Prompt builder
# ---------------------------------------------------------------------------


class PromptBuilder:
    """Constructs LLM prompts enriched with structural program analysis context."""

    def build_test_generation_prompt(
        self,
        source_code: str,
        file_path: str,
        language: str = "python",
        taint_flows: list[TaintFlow] | None = None,
        vulnerability_classes: list[VulnerabilityClass] | None = None,
        coverage: CoverageData | None = None,
        structural_context: str = "",
    ) -> str:
        flow_dicts: list[dict[str, Any]] = []
        if taint_flows:
            for flow in taint_flows:
                flow_dicts.append(
                    {
                        "vulnerability_class": flow.vulnerability_class.value,
                        "source_label": flow.source.label,
                        "source_type": flow.source.source_type,
                        "sink_label": flow.sink.label,
                        "sink_type": flow.sink.sink_type,
                        "path_length": len(flow.path),
                        "is_sanitized": flow.is_sanitized,
                    }
                )

        coverage_gaps = ""
        if coverage:
            uncovered = set(range(1, coverage.total_lines + 1)) - coverage.covered_lines
            if uncovered:
                sorted_lines = sorted(uncovered)
                coverage_gaps = _format_line_ranges(sorted_lines)

        return SECURITY_TEST_TEMPLATE.render(
            source_code=source_code,
            file_path=file_path,
            language=language,
            taint_flows=flow_dicts,
            vulnerability_classes=[vc.value for vc in (vulnerability_classes or [])],
            coverage_gaps=coverage_gaps,
            structural_context=structural_context,
        )

    def build_oracle_synthesis_prompt(
        self,
        source_code: str,
        language: str = "python",
        taint_flows: list[TaintFlow] | None = None,
    ) -> str:
        flow_dicts: list[dict[str, str]] = []
        if taint_flows:
            for flow in taint_flows:
                flow_dicts.append(
                    {
                        "vulnerability_class": flow.vulnerability_class.value,
                        "source_label": flow.source.label,
                        "sink_label": flow.sink.label,
                    }
                )

        return ORACLE_SYNTHESIS_TEMPLATE.render(
            source_code=source_code,
            language=language,
            taint_flows=flow_dicts,
        )


def _format_line_ranges(lines: list[int]) -> str:
    """Compress a sorted list of line numbers into ranges."""
    if not lines:
        return ""
    ranges: list[str] = []
    start = lines[0]
    end = lines[0]
    for line in lines[1:]:
        if line == end + 1:
            end = line
        else:
            ranges.append(f"{start}-{end}" if start != end else str(start))
            start = end = line
    ranges.append(f"{start}-{end}" if start != end else str(start))
    return "Lines: " + ", ".join(ranges)
