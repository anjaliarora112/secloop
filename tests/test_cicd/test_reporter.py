"""Tests for security reporter."""

from pathlib import Path

from secloop.cicd.reporter import SecurityReporter
from secloop.core.models import Finding, Severity, VulnerabilityClass


class TestSecurityReporter:
    def _make_findings(self) -> list[Finding]:
        return [
            Finding(
                vulnerability_class=VulnerabilityClass.SQL_INJECTION,
                severity=Severity.CRITICAL,
                file_path="app.py",
                start_line=10,
                message="SQL injection via string formatting",
                confidence=0.9,
            ),
            Finding(
                vulnerability_class=VulnerabilityClass.XSS,
                severity=Severity.HIGH,
                file_path="template.py",
                start_line=25,
                message="XSS in template rendering",
                confidence=0.7,
            ),
            Finding(
                vulnerability_class=VulnerabilityClass.CRYPTO_WEAKNESS,
                severity=Severity.MEDIUM,
                file_path="auth.py",
                start_line=5,
                message="Use of MD5 for password hashing",
                confidence=0.8,
            ),
        ]

    def test_generate_sarif(self, tmp_path: Path):
        reporter = SecurityReporter(tmp_path)
        findings = self._make_findings()
        sarif = reporter.generate_sarif(findings)
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"]) == 1
        assert len(sarif["runs"][0]["results"]) == 3

    def test_generate_summary(self, tmp_path: Path):
        reporter = SecurityReporter(tmp_path)
        findings = self._make_findings()
        summary = reporter.generate_summary(findings)
        assert "Total findings: 3" in summary
        assert "CRITICAL" in summary

    def test_generate_json(self, tmp_path: Path):
        reporter = SecurityReporter(tmp_path)
        findings = self._make_findings()
        json_str = reporter.generate_json(findings)
        assert "sql_injection" in json_str

    def test_empty_findings(self, tmp_path: Path):
        reporter = SecurityReporter(tmp_path)
        summary = reporter.generate_summary([])
        assert "No findings detected" in summary

    def test_pipeline_gate_fail(self, tmp_path: Path):
        reporter = SecurityReporter(tmp_path)
        findings = self._make_findings()
        assert reporter.should_fail_pipeline(findings, max_critical=0, max_high=0)

    def test_pipeline_gate_pass(self, tmp_path: Path):
        reporter = SecurityReporter(tmp_path)
        findings = self._make_findings()
        assert not reporter.should_fail_pipeline(findings, max_critical=5, max_high=5)
