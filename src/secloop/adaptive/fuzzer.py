"""Semantically-guided fuzzer integrating CPG structural information.

Addresses Challenge 1 by using structural analysis artifacts (taint flows,
vulnerability patterns) to guide mutation strategies and seed selection,
rather than relying solely on coverage-based exploration.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field

from secloop.adaptive.coverage import CoverageTracker
from secloop.adaptive.mutation import MutationEngine, MutationKind, MutationResult
from secloop.core.models import (
    FeedbackSignal,
    FeedbackSignalKind,
    Finding,
    Severity,
    TaintFlow,
    VulnerabilityClass,
)

logger = logging.getLogger(__name__)


@dataclass
class FuzzTarget:
    """A function or endpoint to fuzz."""

    name: str
    file_path: str
    language: str = "python"
    entry_point: str = ""
    taint_flows: list[TaintFlow] = field(default_factory=list)
    vulnerability_classes: list[VulnerabilityClass] = field(default_factory=list)
    priority: float = 1.0


@dataclass
class FuzzResult:
    """Result of a single fuzz execution."""

    target: str
    input_data: str
    strategy: MutationKind
    crashed: bool = False
    timed_out: bool = False
    new_coverage: bool = False
    oracle_violation: bool = False
    error_message: str = ""
    execution_time_ms: float = 0.0
    finding: Finding | None = None


@dataclass
class FuzzCampaignStats:
    """Statistics for a fuzzing campaign."""

    total_executions: int = 0
    crashes: int = 0
    timeouts: int = 0
    new_coverage_inputs: int = 0
    oracle_violations: int = 0
    unique_findings: int = 0
    elapsed_seconds: float = 0.0
    coverage_rate: float = 0.0


class StructuralFuzzer:
    """Coverage-guided fuzzer augmented with CPG structural information.

    Key innovation over traditional grey-box fuzzing: mutation strategies
    are selected based on taint flow analysis and vulnerability patterns
    from the CPG, not just coverage bitmaps.
    """

    def __init__(
        self,
        mutation_engine: MutationEngine | None = None,
        coverage_tracker: CoverageTracker | None = None,
        max_iterations: int = 10000,
        timeout_seconds: int = 300,
        seed: int | None = None,
    ) -> None:
        self.mutation_engine = mutation_engine or MutationEngine(seed=seed)
        self.coverage = coverage_tracker or CoverageTracker()
        self.max_iterations = max_iterations
        self.timeout_seconds = timeout_seconds

        self._corpus: list[str] = []
        self._interesting: list[MutationResult] = []
        self._findings: list[Finding] = []
        self._feedback_signals: list[FeedbackSignal] = []
        self._stats = FuzzCampaignStats()

    @property
    def stats(self) -> FuzzCampaignStats:
        return self._stats

    @property
    def findings(self) -> list[Finding]:
        return list(self._findings)

    @property
    def feedback_signals(self) -> list[FeedbackSignal]:
        return list(self._feedback_signals)

    def add_seed(self, seed_input: str) -> None:
        """Add an initial seed to the input corpus."""
        self._corpus.append(seed_input)

    def fuzz_target(self, target: FuzzTarget) -> list[FuzzResult]:
        """Run a fuzz campaign against a single target.

        Uses structural information from the target's taint flows to guide
        mutation strategies toward security-relevant code paths.
        """
        results: list[FuzzResult] = []
        start_time = time.monotonic()

        if not self._corpus:
            self._corpus = self._generate_initial_seeds(target)

        strategy_weights = self._compute_strategy_weights(target)

        for _iteration in range(self.max_iterations):
            elapsed = time.monotonic() - start_time
            if elapsed > self.timeout_seconds:
                break

            base_input = self._select_seed()
            strategy = self._select_strategy(strategy_weights)
            vuln_class = target.vulnerability_classes[0] if target.vulnerability_classes else None

            mutation = self.mutation_engine.mutate(base_input, strategy, vuln_class)
            result = self._execute_input(target, mutation)
            results.append(result)

            self._stats.total_executions += 1
            if result.crashed:
                self._stats.crashes += 1
                self._handle_crash(target, mutation, result)
            if result.timed_out:
                self._stats.timeouts += 1
            if result.new_coverage:
                self._stats.new_coverage_inputs += 1
                self._corpus.append(mutation.input_data)
            if result.oracle_violation:
                self._stats.oracle_violations += 1
            if result.finding:
                self._findings.append(result.finding)
                self._stats.unique_findings += 1

        self._stats.elapsed_seconds = time.monotonic() - start_time
        self._stats.coverage_rate = self.coverage.total_line_rate()
        return results

    def _generate_initial_seeds(self, target: FuzzTarget) -> list[str]:
        """Generate initial seeds based on structural information."""
        seeds: list[str] = [""]

        for vuln_class in target.vulnerability_classes:
            security_inputs = self.mutation_engine.generate_security_inputs(vuln_class, count=5)
            seeds.extend(m.input_data for m in security_inputs)

        seeds.extend(["test", "admin", "1", '{"key": "value"}', "<input>"])
        return seeds

    def _compute_strategy_weights(self, target: FuzzTarget) -> dict[MutationKind, float]:
        """Compute mutation strategy weights based on structural analysis."""
        weights: dict[MutationKind, float] = {
            MutationKind.HAVOC: 3.0,
            MutationKind.DICTIONARY: 2.0,
            MutationKind.BOUNDARY: 1.5,
            MutationKind.BIT_FLIP: 1.0,
            MutationKind.BYTE_REPLACE: 1.0,
            MutationKind.INSERT: 1.0,
            MutationKind.DELETE: 0.5,
        }

        if target.taint_flows:
            weights[MutationKind.TAINT_GUIDED] = 5.0
            weights[MutationKind.STRUCTURAL] = 4.0

        if target.vulnerability_classes:
            weights[MutationKind.DICTIONARY] = 4.0

        return weights

    def _select_seed(self) -> str:
        """Select a seed from the corpus, favouring interesting inputs."""
        import random

        if self._interesting and random.random() < 0.3:
            return random.choice(self._interesting).input_data
        return random.choice(self._corpus) if self._corpus else ""

    def _select_strategy(self, weights: dict[MutationKind, float]) -> MutationKind:
        """Weighted random selection of mutation strategy."""
        import random

        strategies = list(weights.keys())
        w = [weights[s] for s in strategies]
        return random.choices(strategies, weights=w, k=1)[0]

    def _execute_input(self, target: FuzzTarget, mutation: MutationResult) -> FuzzResult:
        """Simulate execution of a mutated input against the target.

        In production, this would invoke the actual target function or
        send the input to a running service. Here we perform lightweight
        heuristic checking to detect potential vulnerabilities.
        """
        result = FuzzResult(
            target=target.name,
            input_data=mutation.input_data,
            strategy=mutation.strategy,
        )

        finding = self._check_for_vulnerability(target, mutation.input_data)
        if finding:
            result.finding = finding
            result.oracle_violation = True

        return result

    def _check_for_vulnerability(self, target: FuzzTarget, input_data: str) -> Finding | None:
        """Heuristic vulnerability detection for fuzzer-generated inputs."""
        from secloop.adaptive.mutation import INJECTION_PAYLOADS

        for vuln_class in target.vulnerability_classes:
            payloads = INJECTION_PAYLOADS.get(vuln_class, [])
            for payload in payloads:
                if payload in input_data and len(input_data) > len(payload):
                    return Finding(
                        vulnerability_class=vuln_class,
                        severity=Severity.HIGH,
                        file_path=target.file_path,
                        message=f"Potential {vuln_class.value} via fuzzing: input contains injection payload",
                        confidence=0.4,
                        evidence={
                            "payload": payload[:50],
                            "target": target.name,
                            "strategy": "fuzz",
                        },
                    )
        return None

    def _handle_crash(
        self, target: FuzzTarget, mutation: MutationResult, result: FuzzResult
    ) -> None:
        """Process a crash by emitting a feedback signal."""
        self._interesting.append(mutation)
        self._feedback_signals.append(
            FeedbackSignal(
                kind=FeedbackSignalKind.CRASH,
                source=f"fuzzer:{target.name}",
                payload={
                    "input": mutation.input_data[:200],
                    "error": result.error_message[:200],
                    "strategy": mutation.strategy.value,
                },
            )
        )
