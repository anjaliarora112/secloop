"""CI/CD pipeline integration controller.

Coordinates incremental analysis, caching, and reporting within
CI/CD latency constraints (Challenge 5).
"""

from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING, Any

from secloop.cicd.cache import AnalysisCache
from secloop.cicd.incremental import IncrementalAnalyser
from secloop.cicd.reporter import SecurityReporter
from secloop.polyglot.registry import LanguageRegistry

if TYPE_CHECKING:
    from pathlib import Path

    from secloop.config import SecLoopConfig
    from secloop.core.models import Finding

logger = logging.getLogger(__name__)


class CICDIntegration:
    """Pipeline-aware analysis coordinator.

    Manages the trade-off between analytical depth and pipeline latency:
    - Incremental analysis for changed files only
    - Result caching to avoid redundant re-analysis
    - Adaptive depth tuning based on latency budget
    - SARIF output for CI/CD tool integration
    """

    def __init__(self, config: SecLoopConfig) -> None:
        self.config = config
        self.project_root = config.project_root
        self.output_dir = config.ensure_output_dir()

        self.incremental = IncrementalAnalyser(self.project_root)
        self.cache = AnalysisCache(self.output_dir / "cache")
        self.reporter = SecurityReporter(self.output_dir / "reports")
        self.language_registry = LanguageRegistry(config.languages)

    def determine_analysis_scope(self, base_ref: str = "HEAD~1") -> dict[str, list[Path]]:
        """Determine which files need analysis based on git changes."""
        if not self.config.incremental:
            return self.language_registry.scan_directory(self.project_root)

        changed_files = self.incremental.get_changed_files(base_ref)
        if not changed_files:
            logger.info("No changed files detected; performing full analysis")
            return self.language_registry.scan_directory(self.project_root)

        all_files = self.language_registry.scan_directory(self.project_root)
        total_count = sum(len(files) for files in all_files.values())

        if self.incremental.should_do_full_analysis(len(changed_files), total_count):
            logger.info("Change ratio high; performing full analysis")
            return all_files

        affected = self.incremental.get_affected_files(changed_files, all_files)
        result: dict[str, list[Path]] = {}
        for path in affected:
            lang = self.language_registry.detect_language(path)
            if lang:
                result.setdefault(lang, []).append(path)

        logger.info(
            "Incremental analysis: %d changed → %d affected files (of %d total)",
            len(changed_files),
            len(affected),
            total_count,
        )
        return result

    def check_cache(self, file_path: Path) -> dict[str, Any] | None:
        """Check if analysis results are cached for this file version."""
        if not self.config.cache_enabled:
            return None
        try:
            content_hash = self.cache.file_hash(file_path)
            return self.cache.get(content_hash)
        except OSError:
            return None

    def store_cache(self, file_path: Path, results: dict[str, Any]) -> None:
        """Cache analysis results for a file."""
        if not self.config.cache_enabled:
            return
        try:
            content_hash = self.cache.file_hash(file_path)
            self.cache.put(content_hash, results)
        except OSError:
            pass

    def report_findings(self, findings: list[Finding]) -> dict[str, str]:
        """Generate all report formats and return paths."""
        paths: dict[str, str] = {}

        self.reporter.generate_sarif(findings)
        paths["sarif"] = str(self.output_dir / "reports" / "secloop-results.sarif")

        self.reporter.generate_summary(findings)
        paths["summary"] = str(self.output_dir / "reports" / "secloop-report.md")

        self.reporter.generate_json(findings)
        paths["json"] = str(self.output_dir / "reports" / "secloop-results.json")

        return paths

    def check_pipeline_gate(
        self, findings: list[Finding], max_critical: int = 0, max_high: int = 0
    ) -> tuple[bool, str]:
        """Check if the pipeline should pass or fail."""
        should_fail = self.reporter.should_fail_pipeline(findings, max_critical, max_high)
        if should_fail:
            critical = sum(1 for f in findings if f.severity.value == "critical")
            high = sum(1 for f in findings if f.severity.value == "high")
            message = (
                f"Pipeline gate FAILED: {critical} critical, {high} high severity findings "
                f"(thresholds: {max_critical} critical, {max_high} high)"
            )
        else:
            message = f"Pipeline gate PASSED: {len(findings)} findings within thresholds"
        return not should_fail, message

    def within_latency_budget(self, start_time: float) -> bool:
        """Check if we're still within the CI/CD latency budget."""
        elapsed = time.monotonic() - start_time
        return elapsed < self.config.ci_latency_budget_seconds
