"""Tests for adaptive test scheduling."""

from secloop.adaptive.coverage import CoverageTracker
from secloop.adaptive.fuzzer import FuzzTarget
from secloop.adaptive.scheduler import AdaptiveScheduler
from secloop.core.models import VulnerabilityClass


class TestAdaptiveScheduler:
    def test_schedule_by_priority(self):
        targets = [
            FuzzTarget(name="low_risk", file_path="safe.py", priority=1.0),
            FuzzTarget(
                name="high_risk",
                file_path="vuln.py",
                vulnerability_classes=[VulnerabilityClass.SQL_INJECTION],
                priority=5.0,
            ),
        ]
        scheduler = AdaptiveScheduler(total_budget_seconds=60)
        scheduled = scheduler.schedule(targets)
        assert len(scheduled) == 2
        # Higher priority (more negative) should be first
        assert abs(scheduled[0].priority) >= abs(scheduled[1].priority)

    def test_time_budget_allocation(self):
        targets = [
            FuzzTarget(name="a", file_path="a.py", priority=1.0),
            FuzzTarget(name="b", file_path="b.py", priority=3.0),
        ]
        scheduler = AdaptiveScheduler(total_budget_seconds=100)
        scheduled = scheduler.schedule(targets)
        total_budget = sum(t.time_budget_seconds for t in scheduled)
        assert total_budget > 0

    def test_coverage_affects_priority(self):
        coverage = CoverageTracker()
        coverage.merge("a.py", {1, 2, 3, 4, 5}, total_lines=5)  # 100% covered
        coverage.merge("b.py", {1}, total_lines=10)  # 10% covered

        targets = [
            FuzzTarget(name="a", file_path="a.py"),
            FuzzTarget(name="b", file_path="b.py"),
        ]
        scheduler = AdaptiveScheduler(coverage_tracker=coverage)
        scheduled = scheduler.schedule(targets)
        # b.py should have higher priority (less covered)
        b_task = next(t for t in scheduled if t.target.name == "b")
        a_task = next(t for t in scheduled if t.target.name == "a")
        assert abs(b_task.priority) > abs(a_task.priority)

    def test_finding_history_boost(self):
        scheduler = AdaptiveScheduler()
        scheduler.record_finding("risky_func")
        scheduler.record_finding("risky_func")

        targets = [
            FuzzTarget(name="risky_func", file_path="risky.py"),
            FuzzTarget(name="safe_func", file_path="safe.py"),
        ]
        scheduled = scheduler.schedule(targets)
        risky = next(t for t in scheduled if t.target.name == "risky_func")
        safe = next(t for t in scheduled if t.target.name == "safe_func")
        assert abs(risky.priority) > abs(safe.priority)
