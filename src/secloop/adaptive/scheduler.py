"""Adaptive test scheduling based on structural risk and coverage gaps.

Implements priority-based scheduling that allocates more testing effort
to code regions identified as high-risk by structural analysis, directly
addressing Challenge 5 (CI/CD Scalability) by managing latency budgets.
"""

from __future__ import annotations

import heapq
import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from secloop.adaptive.coverage import CoverageTracker
from secloop.core.models import VulnerabilityClass

if TYPE_CHECKING:
    from secloop.adaptive.fuzzer import FuzzTarget

logger = logging.getLogger(__name__)


@dataclass(order=True)
class ScheduledTask:
    """A prioritised testing task."""

    priority: float
    target: FuzzTarget = field(compare=False)
    time_budget_seconds: float = field(default=30.0, compare=False)
    iteration_budget: int = field(default=1000, compare=False)


class AdaptiveScheduler:
    """Schedules testing tasks based on structural risk and coverage.

    Scoring combines:
    - Taint flow density (more taint paths → higher priority)
    - Coverage gap (less covered → higher priority)
    - Vulnerability severity (critical/high → higher priority)
    - Historical finding rate (areas that produced findings → higher priority)
    """

    def __init__(
        self,
        coverage_tracker: CoverageTracker | None = None,
        total_budget_seconds: float = 300.0,
    ) -> None:
        self.coverage = coverage_tracker or CoverageTracker()
        self.total_budget_seconds = total_budget_seconds
        self._finding_history: dict[str, int] = {}

    def schedule(self, targets: list[FuzzTarget]) -> list[ScheduledTask]:
        """Return targets in priority order with time budgets."""
        scored: list[ScheduledTask] = []

        for target in targets:
            score = self._compute_priority(target)
            scored.append(
                ScheduledTask(
                    priority=-score,  # negative for min-heap (highest score first)
                    target=target,
                )
            )

        heapq.heapify(scored)
        ordered = [heapq.heappop(scored) for _ in range(len(scored))]

        total_score = sum(abs(t.priority) for t in ordered) or 1.0
        for task in ordered:
            weight = abs(task.priority) / total_score
            task.time_budget_seconds = max(10.0, self.total_budget_seconds * weight)
            task.iteration_budget = max(100, int(10000 * weight))

        return ordered

    def record_finding(self, target_name: str) -> None:
        self._finding_history[target_name] = self._finding_history.get(target_name, 0) + 1

    def _compute_priority(self, target: FuzzTarget) -> float:
        score = target.priority

        score += len(target.taint_flows) * 2.0

        severity_weights = {
            VulnerabilityClass.SQL_INJECTION: 5.0,
            VulnerabilityClass.COMMAND_INJECTION: 5.0,
            VulnerabilityClass.DESERIALIZATION: 5.0,
            VulnerabilityClass.XSS: 4.0,
            VulnerabilityClass.PATH_TRAVERSAL: 4.0,
            VulnerabilityClass.SSRF: 4.0,
            VulnerabilityClass.AUTH_BYPASS: 4.0,
        }
        for vc in target.vulnerability_classes:
            score += severity_weights.get(vc, 2.0)

        coverage_data = self.coverage.files.get(target.file_path)
        if coverage_data is not None:
            coverage_gap = 1.0 - coverage_data.line_rate
            score += coverage_gap * 3.0
        else:
            score += 3.0

        historical = self._finding_history.get(target.name, 0)
        score += min(historical * 1.5, 10.0)

        return score
