"""Tests for the structural fuzzer."""

from secloop.adaptive.fuzzer import FuzzTarget, StructuralFuzzer
from secloop.core.models import VulnerabilityClass


class TestStructuralFuzzer:
    def test_fuzz_target_basic(self):
        target = FuzzTarget(
            name="test_function",
            file_path="test.py",
            vulnerability_classes=[VulnerabilityClass.SQL_INJECTION],
        )
        fuzzer = StructuralFuzzer(max_iterations=100, timeout_seconds=5, seed=42)
        results = fuzzer.fuzz_target(target)
        assert len(results) > 0
        assert fuzzer.stats.total_executions > 0

    def test_fuzz_with_seeds(self):
        target = FuzzTarget(
            name="search",
            file_path="app.py",
            vulnerability_classes=[VulnerabilityClass.XSS],
        )
        fuzzer = StructuralFuzzer(max_iterations=50, timeout_seconds=5, seed=42)
        fuzzer.add_seed("normal_input")
        fuzzer.add_seed("<script>alert(1)</script>")
        results = fuzzer.fuzz_target(target)
        assert len(results) > 0

    def test_stats_tracking(self):
        target = FuzzTarget(
            name="test",
            file_path="test.py",
            vulnerability_classes=[VulnerabilityClass.COMMAND_INJECTION],
        )
        fuzzer = StructuralFuzzer(max_iterations=20, timeout_seconds=5, seed=42)
        fuzzer.fuzz_target(target)
        stats = fuzzer.stats
        assert stats.total_executions == 20

    def test_empty_vuln_classes(self):
        target = FuzzTarget(name="generic", file_path="test.py")
        fuzzer = StructuralFuzzer(max_iterations=10, timeout_seconds=5, seed=42)
        results = fuzzer.fuzz_target(target)
        assert len(results) == 10
