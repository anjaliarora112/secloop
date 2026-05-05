"""Security finding reporter for CI/CD pipeline output.

Produces machine-readable (SARIF) and human-readable reports.
"""

from __future__ import annotations

import json
import logging
import time
from typing import TYPE_CHECKING, Any

from secloop.core.models import Finding, Severity

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)


class SecurityReporter:
    """Generates security reports in multiple formats."""

    def __init__(self, output_dir: Path) -> None:
        self.output_dir = output_dir
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate_sarif(self, findings: list[Finding], tool_name: str = "secloop") -> dict[str, Any]:
        """Generate SARIF v2.1.0 report for CI/CD integration."""
        results: list[dict[str, Any]] = []
        rules: list[dict[str, Any]] = []
        seen_rules: set[str] = set()

        for finding in findings:
            rule_id = finding.vulnerability_class.value
            if rule_id not in seen_rules:
                seen_rules.add(rule_id)
                rules.append(
                    {
                        "id": rule_id,
                        "name": rule_id.replace("_", " ").title(),
                        "shortDescription": {"text": finding.vulnerability_class.value},
                        "defaultConfiguration": {
                            "level": _severity_to_sarif_level(finding.severity)
                        },
                    }
                )

            result: dict[str, Any] = {
                "ruleId": rule_id,
                "level": _severity_to_sarif_level(finding.severity),
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file_path},
                            "region": {
                                "startLine": max(1, finding.start_line),
                                "endLine": max(1, finding.end_line or finding.start_line),
                            },
                        }
                    }
                ],
                "properties": {
                    "confidence": finding.confidence,
                    "secloop-id": finding.id,
                },
            }
            results.append(result)

        sarif: dict[str, Any] = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": tool_name,
                            "version": "1.0.0",
                            "informationUri": "https://github.com/anjaliarora112/secloop",
                            "rules": rules,
                        }
                    },
                    "results": results,
                }
            ],
        }

        output_path = self.output_dir / "secloop-results.sarif"
        output_path.write_text(json.dumps(sarif, indent=2))
        logger.info("SARIF report written to %s", output_path)

        return sarif

    def generate_summary(self, findings: list[Finding]) -> str:
        """Generate a human-readable summary."""
        if not findings:
            return "SecLoop Security Analysis: No findings detected."

        by_severity: dict[str, int] = {}
        by_class: dict[str, int] = {}
        for f in findings:
            by_severity[f.severity.value] = by_severity.get(f.severity.value, 0) + 1
            by_class[f.vulnerability_class.value] = by_class.get(f.vulnerability_class.value, 0) + 1

        lines = [
            "# SecLoop Security Analysis Report",
            "",
            f"**Total findings: {len(findings)}**",
            "",
            "## By Severity",
        ]
        for sev in ["critical", "high", "medium", "low", "info"]:
            count = by_severity.get(sev, 0)
            if count:
                lines.append(f"- {sev.upper()}: {count}")

        lines.extend(["", "## By Vulnerability Class"])
        for vc, count in sorted(by_class.items(), key=lambda x: -x[1]):
            lines.append(f"- {vc}: {count}")

        lines.extend(["", "## Details", ""])
        for i, f in enumerate(findings[:50], 1):
            lines.append(
                f"{i}. [{f.severity.value.upper()}] **{f.vulnerability_class.value}** "
                f"in `{f.file_path}:{f.start_line}` — {f.message}"
            )

        if len(findings) > 50:
            lines.append(f"\n... and {len(findings) - 50} more findings")

        summary = "\n".join(lines)

        output_path = self.output_dir / "secloop-report.md"
        output_path.write_text(summary)

        return summary

    def generate_json(self, findings: list[Finding]) -> str:
        """Generate JSON report."""
        data = {
            "tool": "secloop",
            "version": "1.0.0",
            "timestamp": time.time(),
            "total_findings": len(findings),
            "findings": [f.model_dump() for f in findings],
        }
        output_path = self.output_dir / "secloop-results.json"
        content = json.dumps(data, indent=2, default=str)
        output_path.write_text(content)
        return content

    def should_fail_pipeline(
        self, findings: list[Finding], max_critical: int = 0, max_high: int = 0
    ) -> bool:
        """Determine if the CI pipeline should fail based on findings."""
        critical_count = sum(1 for f in findings if f.severity == Severity.CRITICAL)
        high_count = sum(1 for f in findings if f.severity == Severity.HIGH)
        return critical_count > max_critical or high_count > max_high


def _severity_to_sarif_level(severity: Severity) -> str:
    mapping = {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "note",
    }
    return mapping.get(severity, "warning")
