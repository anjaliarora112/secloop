"""Feedback signal types and processing."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from secloop.core.models import FeedbackSignal, FeedbackSignalKind

logger = logging.getLogger(__name__)


@dataclass
class ProcessedSignal:
    """A feedback signal after processing and normalization."""

    original: FeedbackSignal
    priority: float = 1.0
    actions: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


class SignalProcessor:
    """Processes raw feedback signals into actionable updates."""

    _priority_map: dict[FeedbackSignalKind, float] = {
        FeedbackSignalKind.CRASH: 10.0,
        FeedbackSignalKind.SANITIZER_VIOLATION: 9.0,
        FeedbackSignalKind.ORACLE_VERDICT: 8.0,
        FeedbackSignalKind.TRIAGE: 7.0,
        FeedbackSignalKind.MUTATION_SCORE: 5.0,
        FeedbackSignalKind.COVERAGE_INCREMENT: 3.0,
        FeedbackSignalKind.COMPILATION_RESULT: 2.0,
        FeedbackSignalKind.WARNING_HISTORY: 1.0,
    }

    def process(self, signal: FeedbackSignal) -> ProcessedSignal:
        """Process a raw feedback signal into an actionable processed signal."""
        priority = self._priority_map.get(signal.kind, 1.0)
        actions = self._determine_actions(signal)

        return ProcessedSignal(
            original=signal,
            priority=priority,
            actions=actions,
            metadata={"processed": True},
        )

    def process_batch(self, signals: list[FeedbackSignal]) -> list[ProcessedSignal]:
        processed = [self.process(s) for s in signals]
        processed.sort(key=lambda p: p.priority, reverse=True)
        return processed

    def _determine_actions(self, signal: FeedbackSignal) -> list[str]:
        """Determine what actions should be taken based on the signal."""
        dispatch: dict[FeedbackSignalKind, list[str]] = {
            FeedbackSignalKind.CRASH: [
                "re_analyse_crash_location",
                "update_taint_model",
                "increase_fuzzing_priority",
                "generate_regression_test",
            ],
            FeedbackSignalKind.SANITIZER_VIOLATION: [
                "update_taint_annotations",
                "re_analyse_violation_neighbourhood",
                "generate_targeted_test",
            ],
            FeedbackSignalKind.ORACLE_VERDICT: [
                "update_finding_confidence",
                "refine_oracle_thresholds",
            ],
            FeedbackSignalKind.TRIAGE: [
                "update_pattern_weights",
                "adjust_false_positive_model",
                "retrain_vulnerability_classifier",
            ],
            FeedbackSignalKind.COVERAGE_INCREMENT: [
                "update_coverage_model",
                "re_prioritize_uncovered_regions",
            ],
            FeedbackSignalKind.MUTATION_SCORE: [
                "identify_weak_test_regions",
                "generate_mutation_killing_tests",
            ],
            FeedbackSignalKind.COMPILATION_RESULT: [
                "fix_generated_test_syntax",
                "update_language_model_constraints",
            ],
            FeedbackSignalKind.WARNING_HISTORY: [
                "update_warning_trend_analysis",
                "adjust_analysis_priorities",
            ],
        }
        return dispatch.get(signal.kind, ["log_unhandled_signal"])
