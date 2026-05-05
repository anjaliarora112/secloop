"""Structural model update policies.

Translates runtime feedback signals into structural model revisions
(Challenge 2) without introducing unsoundness.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from secloop.core.models import FeedbackSignal, FeedbackSignalKind

if TYPE_CHECKING:
    from secloop.structural.cpg import CodePropertyGraph

logger = logging.getLogger(__name__)


@dataclass
class ModelUpdate:
    """A recorded update to the structural model."""

    update_type: str
    target_node: str = ""
    target_file: str = ""
    properties_changed: dict[str, Any] = field(default_factory=dict)
    reason: str = ""


class StructuralModelUpdater:
    """Applies runtime feedback to update the persistent CPG model.

    Update policies:
    - Crash at function F → re-analyse F's structural neighbourhood
    - Coverage gap in security-sensitive region → increase analysis priority
    - Sanitizer violation type T → update taint annotations for related memory ops
    - Triage dismissal → reduce weight of vulnerability pattern
    - Triage confirmation → amplify weight toward structurally similar candidates
    """

    def __init__(self) -> None:
        self._updates: list[ModelUpdate] = []

    @property
    def update_history(self) -> list[ModelUpdate]:
        return list(self._updates)

    def apply_signal(self, signal: FeedbackSignal, cpg: CodePropertyGraph) -> list[ModelUpdate]:
        """Apply a feedback signal to update the CPG model."""
        dispatch = {
            FeedbackSignalKind.CRASH: self._apply_crash,
            FeedbackSignalKind.SANITIZER_VIOLATION: self._apply_sanitizer_violation,
            FeedbackSignalKind.COVERAGE_INCREMENT: self._apply_coverage,
            FeedbackSignalKind.TRIAGE: self._apply_triage,
            FeedbackSignalKind.ORACLE_VERDICT: self._apply_oracle_verdict,
            FeedbackSignalKind.MUTATION_SCORE: self._apply_mutation_score,
        }

        handler = dispatch.get(signal.kind)
        if handler is None:
            return []

        updates = handler(signal, cpg)
        self._updates.extend(updates)
        return updates

    def apply_batch(
        self, signals: list[FeedbackSignal], cpg: CodePropertyGraph
    ) -> list[ModelUpdate]:
        all_updates: list[ModelUpdate] = []
        for signal in signals:
            all_updates.extend(self.apply_signal(signal, cpg))
        return all_updates

    def _apply_crash(self, signal: FeedbackSignal, cpg: CodePropertyGraph) -> list[ModelUpdate]:
        """Crash → mark crash site nodes, boost neighbourhood priority."""
        updates: list[ModelUpdate] = []
        source = signal.source
        file_path = signal.payload.get("file_path", "")

        for nid, attrs in cpg.graph.nodes(data=True):
            data = attrs.get("data")
            if data is None or not hasattr(data, "file_path"):
                continue
            if data.file_path == file_path:
                data.properties["crash_proximity"] = data.properties.get("crash_proximity", 0) + 1
                updates.append(
                    ModelUpdate(
                        update_type="crash_proximity_increment",
                        target_node=nid,
                        target_file=file_path,
                        properties_changed={"crash_proximity": data.properties["crash_proximity"]},
                        reason=f"Crash signal from {source}",
                    )
                )

        return updates

    def _apply_sanitizer_violation(
        self, signal: FeedbackSignal, cpg: CodePropertyGraph
    ) -> list[ModelUpdate]:
        """Sanitizer violation → update taint annotations."""
        updates: list[ModelUpdate] = []
        violation_type = signal.payload.get("violation_type", "unknown")
        file_path = signal.payload.get("file_path", "")

        for nid, attrs in cpg.graph.nodes(data=True):
            data = attrs.get("data")
            if data is None or not hasattr(data, "file_path"):
                continue
            if data.file_path == file_path:
                data.properties["sanitizer_violation"] = violation_type
                data.properties["confirmed_vulnerable"] = True
                updates.append(
                    ModelUpdate(
                        update_type="sanitizer_violation_annotation",
                        target_node=nid,
                        target_file=file_path,
                        properties_changed={
                            "sanitizer_violation": violation_type,
                            "confirmed_vulnerable": True,
                        },
                        reason=f"Sanitizer violation: {violation_type}",
                    )
                )

        return updates

    def _apply_coverage(self, signal: FeedbackSignal, cpg: CodePropertyGraph) -> list[ModelUpdate]:
        """Coverage increment → update covered/uncovered node annotations."""
        updates: list[ModelUpdate] = []
        file_path = signal.payload.get("file_path", "")
        covered_lines_raw = signal.payload.get("covered_lines", [])
        covered_lines = set(covered_lines_raw) if isinstance(covered_lines_raw, list) else set()

        uncovered_sensitive = cpg.update_from_coverage(file_path, covered_lines)
        for nid in uncovered_sensitive:
            updates.append(
                ModelUpdate(
                    update_type="uncovered_sensitive_node",
                    target_node=nid,
                    target_file=file_path,
                    properties_changed={"covered": False, "security_sensitive": True},
                    reason="Security-sensitive node not covered by tests",
                )
            )

        return updates

    def _apply_triage(self, signal: FeedbackSignal, cpg: CodePropertyGraph) -> list[ModelUpdate]:
        """Triage decision → update vulnerability pattern weights in CPG."""
        updates: list[ModelUpdate] = []
        decision = signal.payload.get("decision", "")
        pattern_key = signal.payload.get("pattern_key", "")
        new_weight = signal.payload.get("new_weight", 1.0)

        for nid, attrs in cpg.graph.nodes(data=True):
            data = attrs.get("data")
            if data is None:
                continue
            data.properties.get("vuln_pattern_weight", 1.0)
            if pattern_key and hasattr(data, "file_path") and pattern_key.endswith(data.file_path):
                data.properties["vuln_pattern_weight"] = new_weight
                updates.append(
                    ModelUpdate(
                        update_type="triage_weight_update",
                        target_node=nid,
                        properties_changed={
                            "vuln_pattern_weight": new_weight,
                            "triage_decision": decision,
                        },
                        reason=f"Triage {decision} for pattern {pattern_key}",
                    )
                )

        return updates

    def _apply_oracle_verdict(
        self, signal: FeedbackSignal, cpg: CodePropertyGraph
    ) -> list[ModelUpdate]:
        updates: list[ModelUpdate] = []
        verdict = signal.payload.get("verdict", "")
        file_path = signal.payload.get("file_path", "")

        for nid, attrs in cpg.graph.nodes(data=True):
            data = attrs.get("data")
            if data is None or not hasattr(data, "file_path"):
                continue
            if data.file_path == file_path:
                data.properties.setdefault("oracle_verdicts", [])
                data.properties["oracle_verdicts"].append(verdict)
                updates.append(
                    ModelUpdate(
                        update_type="oracle_verdict_annotation",
                        target_node=nid,
                        target_file=file_path,
                        properties_changed={"oracle_verdict": verdict},
                        reason=f"Oracle verdict: {verdict}",
                    )
                )

        return updates

    def _apply_mutation_score(
        self, signal: FeedbackSignal, cpg: CodePropertyGraph
    ) -> list[ModelUpdate]:
        updates: list[ModelUpdate] = []
        file_path = signal.payload.get("file_path", "")
        score = signal.payload.get("score", 0.0)

        for _nid, attrs in cpg.graph.nodes(data=True):
            data = attrs.get("data")
            if data is None or not hasattr(data, "file_path"):
                continue
            if data.file_path == file_path:
                data.properties["mutation_score"] = score
                if score < 0.5:
                    data.properties["weak_test_coverage"] = True

        if score < 0.5:
            updates.append(
                ModelUpdate(
                    update_type="weak_mutation_score",
                    target_file=file_path,
                    properties_changed={"mutation_score": score, "weak_test_coverage": True},
                    reason=f"Low mutation score ({score:.2f}) indicates weak tests",
                )
            )

        return updates
