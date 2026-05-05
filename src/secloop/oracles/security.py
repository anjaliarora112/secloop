"""Security oracle framework: automated verification of security properties.

Directly addresses Challenge 3 (Security-Oriented Test Oracles) from the survey.
Moves beyond generic behavioural oracles (crash/coverage) to detect semantic
security property violations.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from secloop.core.models import Finding, Severity, VulnerabilityClass


class OracleVerdict(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"


@dataclass
class OracleResult:
    """Result of an oracle check."""

    oracle_name: str
    verdict: OracleVerdict
    vulnerability_class: VulnerabilityClass
    severity: Severity = Severity.MEDIUM
    message: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.5

    def to_finding(self, file_path: str = "", start_line: int = 0) -> Finding:
        return Finding(
            vulnerability_class=self.vulnerability_class,
            severity=self.severity,
            file_path=file_path,
            start_line=start_line,
            message=f"[Oracle: {self.oracle_name}] {self.message}",
            confidence=self.confidence,
            evidence=self.evidence,
        )


class SecurityOracle(ABC):
    """Base class for security-specific test oracles."""

    @property
    @abstractmethod
    def name(self) -> str: ...

    @property
    @abstractmethod
    def vulnerability_class(self) -> VulnerabilityClass: ...

    @abstractmethod
    def check(
        self, input_data: str, output_data: str, context: dict[str, Any] | None = None
    ) -> OracleResult: ...


class InputValidationOracle(SecurityOracle):
    """Verifies that dangerous input patterns are rejected or sanitized."""

    _dangerous_patterns: dict[VulnerabilityClass, list[re.Pattern[str]]] = {
        VulnerabilityClass.SQL_INJECTION: [
            re.compile(r"(?i)\b(UNION\s+SELECT|DROP\s+TABLE|INSERT\s+INTO|DELETE\s+FROM)\b"),
            re.compile(r"['\"]\s*OR\s+['\"]\d+['\"]=['\"]"),
            re.compile(r";\s*--"),
        ],
        VulnerabilityClass.XSS: [
            re.compile(r"<script[\s>]", re.IGNORECASE),
            re.compile(r"javascript\s*:", re.IGNORECASE),
            re.compile(r"on\w+\s*=", re.IGNORECASE),
        ],
        VulnerabilityClass.COMMAND_INJECTION: [
            re.compile(r"[;&|`$]\s*\w+"),
            re.compile(r"\$\([^)]+\)"),
        ],
        VulnerabilityClass.PATH_TRAVERSAL: [
            re.compile(r"\.\./"),
            re.compile(r"\.\.\\"),
        ],
    }

    def __init__(
        self, target_vuln_class: VulnerabilityClass = VulnerabilityClass.SQL_INJECTION
    ) -> None:
        self._target_class = target_vuln_class

    @property
    def name(self) -> str:
        return f"input_validation_{self._target_class.value}"

    @property
    def vulnerability_class(self) -> VulnerabilityClass:
        return self._target_class

    def check(
        self, input_data: str, output_data: str, context: dict[str, Any] | None = None
    ) -> OracleResult:
        patterns = self._dangerous_patterns.get(self._target_class, [])
        input_has_payload = any(p.search(input_data) for p in patterns)

        if not input_has_payload:
            return OracleResult(
                oracle_name=self.name,
                verdict=OracleVerdict.PASS,
                vulnerability_class=self._target_class,
                message="Input does not contain dangerous patterns",
            )

        output_has_payload = any(p.search(output_data) for p in patterns)
        if output_has_payload:
            return OracleResult(
                oracle_name=self.name,
                verdict=OracleVerdict.FAIL,
                vulnerability_class=self._target_class,
                severity=Severity.HIGH,
                message=f"Dangerous {self._target_class.value} pattern passed through to output unsanitized",
                confidence=0.8,
                evidence={"input": input_data[:200], "output_excerpt": output_data[:200]},
            )

        return OracleResult(
            oracle_name=self.name,
            verdict=OracleVerdict.PASS,
            vulnerability_class=self._target_class,
            message="Dangerous input pattern was sanitized or rejected",
        )


class InformationDisclosureOracle(SecurityOracle):
    """Detects information disclosure in error responses and outputs."""

    _sensitive_patterns = [
        re.compile(r"(?i)stack\s*trace"),
        re.compile(r"(?i)traceback\s*\(most recent"),
        re.compile(r"(?i)(password|secret|api_key|token)\s*[:=]\s*\S+"),
        re.compile(r"(?i)internal\s+server\s+error.*at\s+line\s+\d+"),
        re.compile(r"/(?:home|usr|var|etc)/\S+:\d+"),
        re.compile(r"(?i)sql\s*(?:error|syntax|exception)"),
        re.compile(r"(?i)connection\s+string"),
        re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"),  # IP addresses
    ]

    @property
    def name(self) -> str:
        return "information_disclosure"

    @property
    def vulnerability_class(self) -> VulnerabilityClass:
        return VulnerabilityClass.INFO_DISCLOSURE

    def check(
        self, input_data: str, output_data: str, context: dict[str, Any] | None = None
    ) -> OracleResult:
        violations: list[str] = []
        for pattern in self._sensitive_patterns:
            matches = pattern.findall(output_data)
            if matches:
                violations.extend(matches[:3])

        if violations:
            return OracleResult(
                oracle_name=self.name,
                verdict=OracleVerdict.FAIL,
                vulnerability_class=VulnerabilityClass.INFO_DISCLOSURE,
                severity=Severity.MEDIUM,
                message="Output contains potentially sensitive information",
                confidence=0.6,
                evidence={"violations": violations[:5], "output_length": len(output_data)},
            )

        return OracleResult(
            oracle_name=self.name,
            verdict=OracleVerdict.PASS,
            vulnerability_class=VulnerabilityClass.INFO_DISCLOSURE,
            message="No sensitive information detected in output",
        )


class AuthorizationOracle(SecurityOracle):
    """Verifies authorization boundaries are enforced."""

    @property
    def name(self) -> str:
        return "authorization_check"

    @property
    def vulnerability_class(self) -> VulnerabilityClass:
        return VulnerabilityClass.AUTH_BYPASS

    def check(
        self, input_data: str, output_data: str, context: dict[str, Any] | None = None
    ) -> OracleResult:
        ctx = context or {}
        expected_role = ctx.get("expected_role", "")
        actual_role = ctx.get("actual_role", "")
        resource_accessed = ctx.get("resource_accessed", False)

        if not expected_role or not actual_role:
            return OracleResult(
                oracle_name=self.name,
                verdict=OracleVerdict.INCONCLUSIVE,
                vulnerability_class=VulnerabilityClass.AUTH_BYPASS,
                message="Insufficient context for authorization check",
            )

        if actual_role != expected_role and resource_accessed:
            return OracleResult(
                oracle_name=self.name,
                verdict=OracleVerdict.FAIL,
                vulnerability_class=VulnerabilityClass.AUTH_BYPASS,
                severity=Severity.CRITICAL,
                message=f"Authorization bypass: role '{actual_role}' accessed resource requiring '{expected_role}'",
                confidence=0.9,
                evidence={"expected_role": expected_role, "actual_role": actual_role},
            )

        return OracleResult(
            oracle_name=self.name,
            verdict=OracleVerdict.PASS,
            vulnerability_class=VulnerabilityClass.AUTH_BYPASS,
            message="Authorization properly enforced",
        )


class OracleEngine:
    """Runs a suite of security oracles against test execution results."""

    def __init__(self) -> None:
        self.oracles: list[SecurityOracle] = [
            InputValidationOracle(VulnerabilityClass.SQL_INJECTION),
            InputValidationOracle(VulnerabilityClass.XSS),
            InputValidationOracle(VulnerabilityClass.COMMAND_INJECTION),
            InputValidationOracle(VulnerabilityClass.PATH_TRAVERSAL),
            InformationDisclosureOracle(),
            AuthorizationOracle(),
        ]

    def add_oracle(self, oracle: SecurityOracle) -> None:
        self.oracles.append(oracle)

    def check_all(
        self, input_data: str, output_data: str, context: dict[str, Any] | None = None
    ) -> list[OracleResult]:
        results: list[OracleResult] = []
        for oracle in self.oracles:
            result = oracle.check(input_data, output_data, context)
            results.append(result)
        return results

    def check_failures(
        self, input_data: str, output_data: str, context: dict[str, Any] | None = None
    ) -> list[OracleResult]:
        """Return only failing oracle results."""
        return [
            r
            for r in self.check_all(input_data, output_data, context)
            if r.verdict == OracleVerdict.FAIL
        ]

    def findings_from_results(
        self, results: list[OracleResult], file_path: str = "", start_line: int = 0
    ) -> list[Finding]:
        return [
            r.to_finding(file_path, start_line) for r in results if r.verdict == OracleVerdict.FAIL
        ]
