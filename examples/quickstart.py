"""SecLoop quickstart example.

Demonstrates how to run a complete adaptive security analysis
on a project directory.
"""

from pathlib import Path

from secloop.config import FeedbackMode, SecLoopConfig
from secloop.core.engine import SecLoopEngine


def main() -> None:
    config = SecLoopConfig(
        project_root=Path("."),
        output_dir=Path(".secloop"),
        languages=["python", "javascript"],
        feedback_mode=FeedbackMode.CLOSED_LOOP,
        max_iterations=5,
        ci_latency_budget_seconds=120,
    )

    engine = SecLoopEngine(config)
    try:
        session = engine.run()

        print(f"\n{'='*60}")
        print(f"SecLoop Analysis Complete")
        print(f"{'='*60}")
        print(f"Files analysed: {engine.cpg.stats.file_count}")
        print(f"CPG nodes: {engine.cpg.stats.node_count}")
        print(f"Taint flows: {engine.cpg.stats.taint_flows}")
        print(f"Findings: {len(session.findings)}")
        print(f"Coverage: {session.total_coverage_rate():.1%}")
        print(f"Feedback iterations: {session.iteration}")

        for finding in session.findings[:10]:
            print(
                f"\n  [{finding.severity.value.upper()}] {finding.vulnerability_class.value}"
                f"\n    File: {finding.file_path}:{finding.start_line}"
                f"\n    {finding.message}"
            )

        passed, message = engine.check_gate(max_critical=0, max_high=5)
        print(f"\nPipeline gate: {message}")
    finally:
        engine.close()


if __name__ == "__main__":
    main()
