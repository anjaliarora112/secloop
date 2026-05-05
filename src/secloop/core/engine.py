"""Main SecLoop orchestration engine.

Coordinates all five subsystems into a unified adaptive security testing loop:
1. Structural analysis (CPG construction, taint analysis, vulnerability querying)
2. Adaptive testing (fuzzing, mutation, coverage)
3. LLM test generation (structurally grounded prompt construction)
4. Security oracles (semantic property verification)
5. Feedback loop (closed-loop static-dynamic coupling)

Within CI/CD latency constraints (Challenge 5) using incremental analysis
and caching.
"""

from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING

from secloop.adaptive.coverage import CoverageTracker
from secloop.adaptive.fuzzer import FuzzTarget, StructuralFuzzer
from secloop.adaptive.mutation import MutationEngine
from secloop.adaptive.scheduler import AdaptiveScheduler
from secloop.cicd.integration import CICDIntegration
from secloop.config import FeedbackMode, SecLoopConfig
from secloop.core.models import (
    AnalysisSession,
    Finding,
)
from secloop.feedback.loop import FeedbackLoopController
from secloop.feedback.model_updater import StructuralModelUpdater
from secloop.feedback.triage import TriageFeedbackEngine
from secloop.oracles.security import OracleEngine
from secloop.polyglot.bridge import CrossLanguageBridge
from secloop.polyglot.registry import LanguageRegistry
from secloop.storage.db import SecLoopDB
from secloop.structural.cpg import CodePropertyGraph
from secloop.structural.query import VulnerabilityQueryEngine

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)


class SecLoopEngine:
    """The unified adaptive security testing engine.

    Usage::

        engine = SecLoopEngine(config)
        session = engine.run()
        print(session.findings)
    """

    def __init__(self, config: SecLoopConfig | None = None) -> None:
        self.config = config or SecLoopConfig()
        self.config.ensure_output_dir()

        self.cpg = CodePropertyGraph()
        self.coverage = CoverageTracker()
        self.oracle_engine = OracleEngine()
        self.triage_engine = TriageFeedbackEngine(
            weight_decay=self.config.triage_weight_decay,
            weight_boost=self.config.triage_weight_boost,
        )
        self.feedback_loop = FeedbackLoopController(triage_engine=self.triage_engine)
        self.model_updater = StructuralModelUpdater()
        self.language_registry = LanguageRegistry(self.config.languages)
        self.cross_language_bridge = CrossLanguageBridge()
        self.cicd = CICDIntegration(self.config)
        self.db = SecLoopDB(self.config.db_url)

        self._session: AnalysisSession | None = None

    @property
    def session(self) -> AnalysisSession | None:
        return self._session

    def run(self, base_ref: str = "HEAD~1") -> AnalysisSession:
        """Execute a full adaptive security testing session."""
        start_time = time.monotonic()
        session = AnalysisSession(project_root=str(self.config.project_root))
        self._session = session

        logger.info("SecLoop analysis starting for %s", self.config.project_root)

        # Phase 1: Structural Analysis
        files_by_language = self.cicd.determine_analysis_scope(base_ref)
        self._build_cpg(files_by_language)

        # Phase 2: Vulnerability Querying
        query_engine = VulnerabilityQueryEngine(self.cpg)
        structural_findings = query_engine.run_all_builtin()

        # Run taint analysis per language
        taint_findings: list[Finding] = []
        for language in files_by_language:
            self.cpg.run_taint_analysis(language)
            tf = self.cpg.generate_findings()
            taint_findings.extend(tf)

        all_findings = structural_findings + taint_findings

        # Phase 3: Cross-language analysis
        boundaries = self.cross_language_bridge.detect_boundaries(self.cpg)
        if boundaries:
            logger.info("Detected %d cross-language boundaries", len(boundaries))

        # Phase 4: Apply triage suppression from historical data
        kept, suppressed = self.triage_engine.suppress_likely_false_positives(all_findings)
        if suppressed:
            logger.info(
                "Suppressed %d likely false positives based on triage history", len(suppressed)
            )
        session.findings.extend(kept)

        # Phase 5: Adaptive Testing (within latency budget)
        if self.cicd.within_latency_budget(start_time):
            fuzz_findings = self._run_adaptive_testing(session, start_time)
            session.findings.extend(fuzz_findings)

        # Phase 6: Closed-loop feedback
        if self.config.feedback_mode == FeedbackMode.CLOSED_LOOP:
            self._run_feedback_loop(session, start_time)

        # Phase 7: Reporting
        report_paths = self.cicd.report_findings(session.findings)
        session.metadata["report_paths"] = report_paths

        # Persist
        self._persist_session(session)

        elapsed = time.monotonic() - start_time
        logger.info(
            "SecLoop analysis complete: %d findings in %.1fs",
            len(session.findings),
            elapsed,
        )

        return session

    def _build_cpg(self, files_by_language: dict[str, list[Path]]) -> None:
        """Build the Code Property Graph from source files."""
        for language, files in files_by_language.items():
            for file_path in files:
                cached = self.cicd.check_cache(file_path)
                if cached is not None:
                    continue

                try:
                    self.cpg.add_file(file_path, language)
                except Exception as exc:
                    logger.warning("Failed to add %s to CPG: %s", file_path, exc)

        logger.info(
            "CPG built: %d nodes, %d edges, %d files",
            self.cpg.stats.node_count,
            self.cpg.stats.edge_count,
            self.cpg.stats.file_count,
        )

    def _run_adaptive_testing(self, session: AnalysisSession, start_time: float) -> list[Finding]:
        """Run structurally-guided fuzzing on high-priority targets."""
        findings: list[Finding] = []

        targets = self._identify_fuzz_targets(session)
        if not targets:
            return findings

        scheduler = AdaptiveScheduler(
            coverage_tracker=self.coverage,
            total_budget_seconds=self.config.ci_latency_budget_seconds / 2,
        )
        scheduled = scheduler.schedule(targets)

        for task in scheduled[:10]:
            if not self.cicd.within_latency_budget(start_time):
                break

            fuzzer = StructuralFuzzer(
                mutation_engine=MutationEngine(),
                coverage_tracker=self.coverage,
                max_iterations=task.iteration_budget,
                timeout_seconds=int(task.time_budget_seconds),
            )

            fuzzer.fuzz_target(task.target)
            findings.extend(fuzzer.findings)

            for signal in fuzzer.feedback_signals:
                self.feedback_loop.submit_signal(signal)

        return findings

    def _identify_fuzz_targets(self, session: AnalysisSession) -> list[FuzzTarget]:
        """Convert CPG findings into fuzz targets."""
        targets: list[FuzzTarget] = []
        seen_functions: set[str] = set()

        for flow in self.cpg.taint_flows:
            if flow.is_sanitized:
                continue

            target_key = f"{flow.sink.node_id}"
            if target_key in seen_functions:
                continue
            seen_functions.add(target_key)

            sink_data = self.cpg.graph.nodes.get(flow.sink.node_id, {}).get("data")
            file_path = ""
            language = "python"
            if sink_data and hasattr(sink_data, "file_path"):
                file_path = sink_data.file_path
            if sink_data and hasattr(sink_data, "language"):
                language = sink_data.language

            targets.append(
                FuzzTarget(
                    name=flow.sink.label,
                    file_path=file_path,
                    language=language,
                    taint_flows=[flow],
                    vulnerability_classes=[flow.vulnerability_class],
                    priority=2.0,
                )
            )

        return targets[:20]

    def _run_feedback_loop(self, session: AnalysisSession, start_time: float) -> None:
        """Run closed-loop feedback iterations."""
        max_iterations = min(self.config.max_iterations, 5)

        for _i in range(max_iterations):
            if not self.cicd.within_latency_budget(start_time):
                break

            if not self.feedback_loop.should_continue(session, max_iterations):
                break

            iteration = self.feedback_loop.run_iteration(session)
            logger.info(
                "Feedback iteration %d: %d signals, %d structural updates",
                iteration.iteration,
                iteration.signals_processed,
                iteration.structural_updates,
            )

    def _persist_session(self, session: AnalysisSession) -> None:
        """Save session data to the database."""
        try:
            self.db.save_session(
                {
                    "id": session.id,
                    "project_root": session.project_root,
                    "started_at": session.started_at,
                    "iteration_count": session.iteration,
                    "total_findings": len(session.findings),
                    "coverage_rate": session.total_coverage_rate(),
                    "metadata": session.metadata,
                }
            )
            for finding in session.findings:
                self.db.save_finding(finding.model_dump(), session.id)
        except Exception as exc:
            logger.warning("Failed to persist session: %s", exc)

    def check_gate(self, max_critical: int = 0, max_high: int = 0) -> tuple[bool, str]:
        """Check if the analysis passes CI/CD quality gate."""
        if self._session is None:
            return True, "No analysis session to check"
        return self.cicd.check_pipeline_gate(self._session.findings, max_critical, max_high)

    def close(self) -> None:
        self.db.close()
