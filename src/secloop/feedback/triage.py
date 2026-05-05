"""Human triage feedback integration.

A novel contribution not found in any surveyed system: incorporating
security engineer triage decisions as a feedback mechanism for refining
structural models and testing strategies.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from secloop.core.models import (
    FeedbackSignal,
    FeedbackSignalKind,
    Finding,
    TriageDecision,
    TriageRecord,
    VulnerabilityClass,
)

logger = logging.getLogger(__name__)


@dataclass
class PatternWeight:
    """Weight for a vulnerability pattern, updated by triage feedback."""

    pattern_key: str
    weight: float = 1.0
    true_positive_count: int = 0
    false_positive_count: int = 0
    total_triage_count: int = 0

    @property
    def precision(self) -> float:
        total = self.true_positive_count + self.false_positive_count
        return self.true_positive_count / max(total, 1)


class TriageFeedbackEngine:
    """Processes triage decisions to update vulnerability pattern weights.

    When a security engineer dismisses a finding as false positive, the
    weight of that vulnerability pattern decreases. When they confirm
    a true positive, the weight increases, amplifying future generation
    toward structurally similar candidates.
    """

    def __init__(
        self,
        weight_decay: float = 0.9,
        weight_boost: float = 1.5,
    ) -> None:
        self.weight_decay = weight_decay
        self.weight_boost = weight_boost
        self._pattern_weights: dict[str, PatternWeight] = {}
        self._triage_history: list[TriageRecord] = []

    @property
    def pattern_weights(self) -> dict[str, PatternWeight]:
        return dict(self._pattern_weights)

    def record_triage(
        self, finding: Finding, decision: TriageDecision, engineer: str = "", notes: str = ""
    ) -> FeedbackSignal:
        """Record a triage decision and update pattern weights."""
        record = TriageRecord(
            finding_id=finding.id,
            decision=decision,
            engineer=engineer,
            notes=notes,
        )
        self._triage_history.append(record)

        pattern_key = self._finding_to_pattern_key(finding)
        weight = self._get_or_create_weight(pattern_key)
        weight.total_triage_count += 1

        if decision == TriageDecision.TRUE_POSITIVE:
            weight.true_positive_count += 1
            weight.weight *= self.weight_boost
            logger.info("Pattern %s boosted to %.2f (TP)", pattern_key, weight.weight)
        elif decision == TriageDecision.FALSE_POSITIVE:
            weight.false_positive_count += 1
            weight.weight *= self.weight_decay
            logger.info("Pattern %s decayed to %.2f (FP)", pattern_key, weight.weight)

        return FeedbackSignal(
            kind=FeedbackSignalKind.TRIAGE,
            source=f"triage:{engineer}",
            payload={
                "finding_id": finding.id,
                "decision": decision.value,
                "pattern_key": pattern_key,
                "new_weight": weight.weight,
                "precision": weight.precision,
            },
        )

    def get_weight(self, vulnerability_class: VulnerabilityClass, file_path: str = "") -> float:
        """Get the current weight for a vulnerability pattern."""
        pattern_key = (
            f"{vulnerability_class.value}:{file_path}" if file_path else vulnerability_class.value
        )
        weight = self._pattern_weights.get(pattern_key)
        if weight is None:
            generic = self._pattern_weights.get(vulnerability_class.value)
            return generic.weight if generic else 1.0
        return weight.weight

    def adjust_finding_confidence(self, finding: Finding) -> Finding:
        """Adjust a finding's confidence based on historical triage patterns."""
        weight = self.get_weight(finding.vulnerability_class, finding.file_path)
        adjusted_confidence = min(1.0, finding.confidence * weight)
        finding.confidence = adjusted_confidence
        return finding

    def suppress_likely_false_positives(
        self, findings: list[Finding], threshold: float = 0.3
    ) -> tuple[list[Finding], list[Finding]]:
        """Split findings into kept and suppressed based on pattern weights."""
        kept: list[Finding] = []
        suppressed: list[Finding] = []

        for finding in findings:
            weight = self.get_weight(finding.vulnerability_class, finding.file_path)
            if weight < threshold:
                suppressed.append(finding)
            else:
                self.adjust_finding_confidence(finding)
                kept.append(finding)

        return kept, suppressed

    def get_high_precision_patterns(self, min_precision: float = 0.7) -> list[PatternWeight]:
        return [
            pw
            for pw in self._pattern_weights.values()
            if pw.precision >= min_precision and pw.total_triage_count >= 3
        ]

    def get_low_precision_patterns(self, max_precision: float = 0.3) -> list[PatternWeight]:
        return [
            pw
            for pw in self._pattern_weights.values()
            if pw.precision <= max_precision and pw.total_triage_count >= 3
        ]

    def summary(self) -> dict[str, int | float]:
        total = len(self._triage_history)
        tp = sum(1 for t in self._triage_history if t.decision == TriageDecision.TRUE_POSITIVE)
        fp = sum(1 for t in self._triage_history if t.decision == TriageDecision.FALSE_POSITIVE)
        return {
            "total_triage_records": total,
            "true_positives": tp,
            "false_positives": fp,
            "precision": tp / max(tp + fp, 1),
            "pattern_count": len(self._pattern_weights),
        }

    def _finding_to_pattern_key(self, finding: Finding) -> str:
        return f"{finding.vulnerability_class.value}:{finding.file_path}"

    def _get_or_create_weight(self, pattern_key: str) -> PatternWeight:
        if pattern_key not in self._pattern_weights:
            self._pattern_weights[pattern_key] = PatternWeight(pattern_key=pattern_key)
        return self._pattern_weights[pattern_key]
