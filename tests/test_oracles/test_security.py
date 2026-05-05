"""Tests for security oracles."""

from secloop.core.models import VulnerabilityClass
from secloop.oracles.security import (
    AuthorizationOracle,
    InformationDisclosureOracle,
    InputValidationOracle,
    OracleEngine,
    OracleVerdict,
)


class TestInputValidationOracle:
    def test_sql_injection_detected(self):
        oracle = InputValidationOracle(VulnerabilityClass.SQL_INJECTION)
        result = oracle.check(
            input_data="' OR '1'='1",
            output_data="' OR '1'='1 found in results",
        )
        assert result.verdict == OracleVerdict.FAIL

    def test_sql_injection_sanitized(self):
        oracle = InputValidationOracle(VulnerabilityClass.SQL_INJECTION)
        result = oracle.check(
            input_data="' OR '1'='1",
            output_data="No results found",
        )
        assert result.verdict == OracleVerdict.PASS

    def test_xss_detected(self):
        oracle = InputValidationOracle(VulnerabilityClass.XSS)
        result = oracle.check(
            input_data="<script>alert(1)</script>",
            output_data="<div><script>alert(1)</script></div>",
        )
        assert result.verdict == OracleVerdict.FAIL

    def test_xss_sanitized(self):
        oracle = InputValidationOracle(VulnerabilityClass.XSS)
        result = oracle.check(
            input_data="<script>alert(1)</script>",
            output_data="<div>&lt;script&gt;alert(1)&lt;/script&gt;</div>",
        )
        assert result.verdict == OracleVerdict.PASS

    def test_safe_input(self):
        oracle = InputValidationOracle(VulnerabilityClass.SQL_INJECTION)
        result = oracle.check(input_data="John", output_data="Hello, John!")
        assert result.verdict == OracleVerdict.PASS

    def test_command_injection(self):
        oracle = InputValidationOracle(VulnerabilityClass.COMMAND_INJECTION)
        result = oracle.check(
            input_data="; rm -rf /",
            output_data="executed: ; rm -rf /",
        )
        assert result.verdict == OracleVerdict.FAIL


class TestInformationDisclosureOracle:
    def test_stack_trace_detected(self):
        oracle = InformationDisclosureOracle()
        result = oracle.check(
            input_data="",
            output_data="Traceback (most recent call last): File '/app/main.py', line 42",
        )
        assert result.verdict == OracleVerdict.FAIL

    def test_clean_output(self):
        oracle = InformationDisclosureOracle()
        result = oracle.check(input_data="", output_data="Operation successful")
        assert result.verdict == OracleVerdict.PASS

    def test_sql_error_detected(self):
        oracle = InformationDisclosureOracle()
        result = oracle.check(
            input_data="",
            output_data="SQL error: syntax error at line 5",
        )
        assert result.verdict == OracleVerdict.FAIL


class TestAuthorizationOracle:
    def test_auth_bypass_detected(self):
        oracle = AuthorizationOracle()
        result = oracle.check(
            input_data="",
            output_data="",
            context={
                "expected_role": "admin",
                "actual_role": "user",
                "resource_accessed": True,
            },
        )
        assert result.verdict == OracleVerdict.FAIL

    def test_auth_enforced(self):
        oracle = AuthorizationOracle()
        result = oracle.check(
            input_data="",
            output_data="",
            context={
                "expected_role": "admin",
                "actual_role": "admin",
                "resource_accessed": True,
            },
        )
        assert result.verdict == OracleVerdict.PASS

    def test_insufficient_context(self):
        oracle = AuthorizationOracle()
        result = oracle.check(input_data="", output_data="")
        assert result.verdict == OracleVerdict.INCONCLUSIVE


class TestOracleEngine:
    def test_check_all(self):
        engine = OracleEngine()
        results = engine.check_all(
            input_data="' OR '1'='1",
            output_data="Found: ' OR '1'='1",
        )
        assert len(results) > 0

    def test_check_failures_only(self):
        engine = OracleEngine()
        failures = engine.check_failures(
            input_data="<script>alert(1)</script>",
            output_data="<script>alert(1)</script>",
        )
        assert all(r.verdict == OracleVerdict.FAIL for r in failures)

    def test_findings_from_results(self):
        engine = OracleEngine()
        results = engine.check_all(
            input_data="'; DROP TABLE users; --",
            output_data="'; DROP TABLE users; -- executed",
        )
        findings = engine.findings_from_results(results, "test.py", 10)
        failed_count = sum(1 for r in results if r.verdict == OracleVerdict.FAIL)
        assert len(findings) == failed_count
