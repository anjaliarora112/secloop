"""LLM-based security test generator.

Routes CPG structural context into LLM prompts, addressing the
generative-automation-without-formal-grounding limitation identified
in the survey (fragmentation dimension 3).
"""

from __future__ import annotations

import logging
import re

import httpx

from secloop.config import SecLoopConfig
from secloop.core.models import (
    CoverageData,
    GeneratedTest,
    TaintFlow,
    VulnerabilityClass,
)
from secloop.llm.prompt import PromptBuilder

logger = logging.getLogger(__name__)


class LLMTestGenerator:
    """Generates security-focused tests using LLM with structural grounding."""

    def __init__(self, config: SecLoopConfig | None = None) -> None:
        self.config = config or SecLoopConfig()
        self.prompt_builder = PromptBuilder()
        self._generation_round = 0
        self._client: httpx.AsyncClient | None = None

    async def generate_test(
        self,
        source_code: str,
        file_path: str,
        function_name: str = "",
        language: str = "python",
        taint_flows: list[TaintFlow] | None = None,
        vulnerability_classes: list[VulnerabilityClass] | None = None,
        coverage: CoverageData | None = None,
        structural_context: str = "",
    ) -> GeneratedTest:
        """Generate a security test using LLM with structural context."""
        self._generation_round += 1

        prompt = self.prompt_builder.build_test_generation_prompt(
            source_code=source_code,
            file_path=file_path,
            language=language,
            taint_flows=taint_flows,
            vulnerability_classes=vulnerability_classes,
            coverage=coverage,
            structural_context=structural_context,
        )

        test_code = await self._call_llm(prompt)

        test_code = self._extract_code_block(test_code, language)

        oracle_assertions = self._extract_assertions(test_code)

        return GeneratedTest(
            target_function=function_name,
            file_path=file_path,
            language=language,
            source_code=test_code,
            vulnerability_class=vulnerability_classes[0] if vulnerability_classes else None,
            structural_context={
                "taint_flow_count": len(taint_flows) if taint_flows else 0,
                "coverage_rate": coverage.line_rate if coverage else 0.0,
                "has_structural_context": bool(structural_context),
            },
            oracle_assertions=oracle_assertions,
            generation_round=self._generation_round,
        )

    async def generate_oracle_assertions(
        self,
        source_code: str,
        language: str = "python",
        taint_flows: list[TaintFlow] | None = None,
    ) -> list[str]:
        """Generate security oracle assertions for a function."""
        prompt = self.prompt_builder.build_oracle_synthesis_prompt(
            source_code=source_code,
            language=language,
            taint_flows=taint_flows,
        )

        response = await self._call_llm(prompt)
        return self._extract_assertions(response)

    async def refine_test(
        self,
        original_test: GeneratedTest,
        feedback: str,
        coverage_delta: str = "",
    ) -> GeneratedTest:
        """Refine a generated test based on execution feedback.

        Implements the iterative refinement loop (Challenge 2) by
        feeding runtime signals back into generation.
        """
        self._generation_round += 1

        prompt = (
            f"Refine the following security test based on execution feedback.\n\n"
            f"## Original Test\n```{original_test.language}\n{original_test.source_code}\n```\n\n"
            f"## Execution Feedback\n{feedback}\n\n"
        )
        if coverage_delta:
            prompt += f"## Coverage Changes\n{coverage_delta}\n\n"
        prompt += (
            "## Requirements\n"
            "1. Fix any compilation or runtime errors\n"
            "2. Strengthen security assertions based on the feedback\n"
            "3. Add test cases for any uncovered vulnerability paths\n"
            "4. Ensure all oracle assertions are executable\n"
        )

        test_code = await self._call_llm(prompt)
        test_code = self._extract_code_block(test_code, original_test.language)

        return GeneratedTest(
            target_function=original_test.target_function,
            file_path=original_test.file_path,
            language=original_test.language,
            source_code=test_code,
            vulnerability_class=original_test.vulnerability_class,
            structural_context=original_test.structural_context,
            oracle_assertions=self._extract_assertions(test_code),
            generation_round=self._generation_round,
        )

    async def _call_llm(self, prompt: str) -> str:
        """Call the LLM API. Falls back to template-based generation if no API key."""
        if not self.config.llm_api_key:
            logger.info("No LLM API key configured; using template-based generation")
            return self._template_fallback(prompt)

        try:
            if self._client is None:
                self._client = httpx.AsyncClient(timeout=60.0)

            response = await self._client.post(
                "https://api.openai.com/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {self.config.llm_api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": self.config.llm_model,
                    "messages": [
                        {"role": "system", "content": "You are a security testing expert."},
                        {"role": "user", "content": prompt},
                    ],
                    "temperature": self.config.llm_temperature,
                    "max_tokens": self.config.llm_max_tokens,
                },
            )
            response.raise_for_status()
            data = response.json()
            content: str = data["choices"][0]["message"]["content"]
            return content
        except Exception as exc:
            logger.warning("LLM API call failed: %s; using template fallback", exc)
            return self._template_fallback(prompt)

    def _template_fallback(self, prompt: str) -> str:
        """Generate template-based test code when LLM is unavailable."""
        language = "python"
        if "javascript" in prompt.lower() or "```javascript" in prompt:
            language = "javascript"
        elif "java" in prompt.lower() and "javascript" not in prompt.lower():
            language = "java"
        elif "```go" in prompt:
            language = "go"

        if language == "python":
            return self._python_test_template(prompt)
        if language == "javascript":
            return self._javascript_test_template(prompt)
        return self._python_test_template(prompt)

    def _python_test_template(self, prompt: str) -> str:
        vuln_classes = re.findall(
            r"(sql_injection|xss|command_injection|path_traversal|ssrf)", prompt.lower()
        )
        test_cases: list[str] = []

        if "sql_injection" in vuln_classes:
            test_cases.append("""
    def test_sql_injection_prevention(self):
        \"\"\"Verify SQL injection payloads are rejected or sanitized.\"\"\"
        payloads = ["' OR '1'='1", "'; DROP TABLE users; --", "' UNION SELECT null --"]
        for payload in payloads:
            result = self.target(payload)
            assert "error" not in str(result).lower() or "invalid" in str(result).lower(), \\
                f"SQL injection payload not properly handled: {payload}"
""")

        if "xss" in vuln_classes:
            test_cases.append("""
    def test_xss_prevention(self):
        \"\"\"Verify XSS payloads are sanitized in output.\"\"\"
        payloads = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>"]
        for payload in payloads:
            result = self.target(payload)
            assert "<script>" not in str(result), f"XSS payload not sanitized: {payload}"
""")

        if "command_injection" in vuln_classes:
            test_cases.append("""
    def test_command_injection_prevention(self):
        \"\"\"Verify command injection payloads are rejected.\"\"\"
        payloads = ["; ls -la", "| cat /etc/passwd", "$(whoami)"]
        for payload in payloads:
            with self.assertRaises((ValueError, TypeError)):
                self.target(payload)
""")

        if "path_traversal" in vuln_classes:
            test_cases.append("""
    def test_path_traversal_prevention(self):
        \"\"\"Verify path traversal attempts are blocked.\"\"\"
        payloads = ["../../../etc/passwd", "..\\\\..\\\\..\\\\windows\\\\system32"]
        for payload in payloads:
            with self.assertRaises((ValueError, PermissionError)):
                self.target(payload)
""")

        if not test_cases:
            test_cases.append("""
    def test_input_validation(self):
        \"\"\"Verify input validation rejects malformed data.\"\"\"
        malformed_inputs = ["", None, "A" * 10000, "\\x00\\x01\\x02"]
        for inp in malformed_inputs:
            try:
                result = self.target(inp)
                assert result is not None
            except (ValueError, TypeError):
                pass  # Expected for invalid input
""")

        return f"""import unittest


class SecurityTest(unittest.TestCase):
    \"\"\"Auto-generated security tests by SecLoop.\"\"\"

    def setUp(self):
        self.target = None  # Set to target function

{"".join(test_cases)}

    def test_boundary_values(self):
        \"\"\"Test boundary value inputs.\"\"\"
        boundaries = ["", " ", "A" * 1000, "-1", "0", "2147483647"]
        for val in boundaries:
            try:
                self.target(val)
            except (ValueError, TypeError, OverflowError):
                pass  # Acceptable error handling


if __name__ == "__main__":
    unittest.main()
"""

    def _javascript_test_template(self, prompt: str) -> str:
        return """const assert = require('assert');

describe('Security Tests', () => {
    const target = null; // Set to target function

    it('should reject SQL injection payloads', () => {
        const payloads = ["' OR '1'='1", "'; DROP TABLE users; --"];
        payloads.forEach(payload => {
            assert.doesNotThrow(() => {
                const result = target(payload);
                assert.ok(!String(result).includes("error"));
            });
        });
    });

    it('should sanitize XSS payloads', () => {
        const payloads = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>"];
        payloads.forEach(payload => {
            const result = target(payload);
            assert.ok(!String(result).includes("<script>"));
        });
    });

    it('should handle boundary values', () => {
        const boundaries = ["", " ", "A".repeat(10000), "null", "undefined"];
        boundaries.forEach(val => {
            assert.doesNotThrow(() => target(val));
        });
    });
});
"""

    def _extract_code_block(self, text: str, language: str) -> str:
        """Extract code from markdown code blocks if present."""
        pattern = rf"```(?:{language})?\s*\n(.*?)```"
        match = re.search(pattern, text, re.DOTALL)
        if match:
            return match.group(1).strip()
        return text.strip()

    def _extract_assertions(self, test_code: str) -> list[str]:
        """Extract assertion statements from generated test code."""
        assertions: list[str] = []
        for line in test_code.splitlines():
            stripped = line.strip()
            if (
                stripped.startswith(("assert ", "assert.", "self.assert", "expect(", "assert."))
                and not stripped.startswith("assert ")
                or stripped.startswith("assert ")
            ):
                assertions.append(stripped)
        return assertions

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None
