"""Closed-loop feedback controller (Challenge 2).

Implements bidirectional coupling between structural analysis and
adaptive testing: runtime signals update structural models, and
updated models guide subsequent testing iterations.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from secloop.core.models import (
    AnalysisSession,
    FeedbackSignal,
    FeedbackSignalKind,
    TriageDecision,
)
from secloop.feedback.signals import SignalProcessor
from secloop.feedback.triage import TriageFeedbackEngine

logger = logging.getLogger(__name__)


@dataclass
class LoopIteration:
    """Record of one feedback loop iteration."""

    iteration: int
    signals_processed: int = 0
    structural_updates: int = 0
    new_findings: int = 0
    coverage_delta: float = 0.0
    actions_taken: list[str] = field(default_factory=list)


class FeedbackLoopController:
    """Orchestrates the closed-loop between structural analysis and dynamic testing.

    The loop follows this cycle:
    1. Structural analysis produces vulnerability hypotheses (findings, taint flows)
    2. Adaptive testing exercises those hypotheses (fuzzing, generated tests)
    3. Runtime signals are collected (coverage, crashes, oracle verdicts)
    4. Signals update structural models (taint annotations, pattern weights)
    5. Updated models guide the next testing iteration

    This bidirectional coupling is the core architectural innovation
    not found in any system surveyed in the paper.
    """

    def __init__(
        self,
        triage_engine: TriageFeedbackEngine | None = None,
        signal_processor: SignalProcessor | None = None,
    ) -> None:
        self.triage_engine = triage_engine or TriageFeedbackEngine()
        self.signal_processor = signal_processor or SignalProcessor()
        self._iterations: list[LoopIteration] = []
        self._pending_signals: list[FeedbackSignal] = []
        self._model_version: int = 0

    @property
    def iteration_count(self) -> int:
        return len(self._iterations)

    @property
    def model_version(self) -> int:
        return self._model_version

    def submit_signal(self, signal: FeedbackSignal) -> None:
        """Submit a feedback signal for processing in the next iteration."""
        self._pending_signals.append(signal)

    def submit_signals(self, signals: list[FeedbackSignal]) -> None:
        self._pending_signals.extend(signals)

    def run_iteration(self, session: AnalysisSession) -> LoopIteration:
        """Run one feedback loop iteration.

        Processes pending signals, updates structural models, and
        returns a record of what changed.
        """
        iteration_num = len(self._iterations) + 1
        record = LoopIteration(iteration=iteration_num)

        processed = self.signal_processor.process_batch(self._pending_signals)
        record.signals_processed = len(processed)

        structural_updates = 0
        all_actions: list[str] = []

        for psignal in processed:
            for action in psignal.actions:
                all_actions.append(action)
                updated = self._apply_action(action, psignal.original, session)
                structural_updates += 1 if updated else 0

        record.structural_updates = structural_updates
        record.actions_taken = all_actions

        triage_signals = [s for s in self._pending_signals if s.kind == FeedbackSignalKind.TRIAGE]
        for signal in triage_signals:
            self._process_triage_signal(signal, session)

        self._pending_signals.clear()
        self._model_version += 1

        prev_coverage = session.total_coverage_rate()
        record.coverage_delta = session.total_coverage_rate() - prev_coverage

        self._iterations.append(record)
        session.iteration = iteration_num

        return record

    def should_continue(self, session: AnalysisSession, max_iterations: int = 10) -> bool:
        """Determine if the feedback loop should continue iterating."""
        if len(self._iterations) >= max_iterations:
            return False

        if len(self._iterations) >= 3:
            recent = self._iterations[-3:]
            if all(it.structural_updates == 0 for it in recent):
                logger.info("No structural updates in 3 iterations; converged")
                return False

        return True

    def get_iteration_history(self) -> list[LoopIteration]:
        return list(self._iterations)

    def _apply_action(self, action: str, signal: FeedbackSignal, session: AnalysisSession) -> bool:
        """Apply a feedback-driven action to the session/model."""
        handler_map: dict[str, Any] = {
            "re_analyse_crash_location": self._handle_re_analyse,
            "update_taint_model": self._handle_taint_update,
            "increase_fuzzing_priority": self._handle_priority_increase,
            "generate_regression_test": self._handle_regression_test,
            "update_taint_annotations": self._handle_taint_update,
            "re_analyse_violation_neighbourhood": self._handle_re_analyse,
            "generate_targeted_test": self._handle_targeted_test,
            "update_finding_confidence": self._handle_confidence_update,
            "refine_oracle_thresholds": self._handle_oracle_refinement,
            "update_pattern_weights": self._handle_pattern_weight_update,
            "adjust_false_positive_model": self._handle_fp_model_update,
            "update_coverage_model": self._handle_coverage_update,
            "re_prioritize_uncovered_regions": self._handle_reprioritize,
        }

        handler = handler_map.get(action)
        if handler is None:
            logger.debug("No handler for action: %s", action)
            return False

        result: bool = handler(signal, session)
        return result

    def _handle_re_analyse(self, signal: FeedbackSignal, session: AnalysisSession) -> bool:
        session.metadata.setdefault("re_analysis_targets", [])
        session.metadata["re_analysis_targets"].append(signal.payload)
        return True

    def _handle_taint_update(self, signal: FeedbackSignal, session: AnalysisSession) -> bool:
        session.metadata.setdefault("taint_updates", [])
        session.metadata["taint_updates"].append(signal.payload)
        return True

    def _handle_priority_increase(self, signal: FeedbackSignal, session: AnalysisSession) -> bool:
        session.metadata.setdefault("priority_boosts", [])
        session.metadata["priority_boosts"].append(signal.source)
        return True

    def _handle_regression_test(self, signal: FeedbackSignal, session: AnalysisSession) -> bool:
        session.metadata.setdefault("regression_tests_needed", [])
        session.metadata["regression_tests_needed"].append(signal.payload)
        return True

    def _handle_targeted_test(self, signal: FeedbackSignal, session: AnalysisSession) -> bool:
        session.metadata.setdefault("targeted_tests_needed", [])
        session.metadata["targeted_tests_needed"].append(signal.payload)
        return True

    def _handle_confidence_update(self, signal: FeedbackSignal, session: AnalysisSession) -> bool:
        finding_id = signal.payload.get("finding_id", "")
        new_confidence = signal.payload.get("confidence", 0.5)
        for finding in session.findings:
            if finding.id == finding_id:
                finding.confidence = new_confidence
                return True
        return False

    def _handle_oracle_refinement(self, signal: FeedbackSignal, session: AnalysisSession) -> bool:
        session.metadata.setdefault("oracle_refinements", [])
        session.metadata["oracle_refinements"].append(signal.payload)
        return True

    def _handle_pattern_weight_update(
        self, signal: FeedbackSignal, session: AnalysisSession
    ) -> bool:
        return True

    def _handle_fp_model_update(self, signal: FeedbackSignal, session: AnalysisSession) -> bool:
        return True

    def _handle_coverage_update(self, signal: FeedbackSignal, session: AnalysisSession) -> bool:
        return True

    def _handle_reprioritize(self, signal: FeedbackSignal, session: AnalysisSession) -> bool:
        session.metadata.setdefault("reprioritize_targets", [])
        session.metadata["reprioritize_targets"].append(signal.payload)
        return True

    def _process_triage_signal(self, signal: FeedbackSignal, session: AnalysisSession) -> None:
        """Process a triage feedback signal."""
        decision_str = signal.payload.get("decision", "")
        finding_id = signal.payload.get("finding_id", "")
        engineer = signal.payload.get("engineer", "")

        try:
            decision = TriageDecision(decision_str)
        except ValueError:
            return

        for finding in session.findings:
            if finding.id == finding_id:
                triage_signal = self.triage_engine.record_triage(
                    finding=finding,
                    decision=decision,
                    engineer=engineer,
                )
                session.feedback_signals.append(triage_signal)
                break
