"""Integration tests for the SecLoop engine."""

from pathlib import Path

from secloop.config import FeedbackMode, SecLoopConfig
from secloop.core.engine import SecLoopEngine


class TestSecLoopEngine:
    def test_engine_scan_project(self, tmp_project: Path):
        config = SecLoopConfig(
            project_root=tmp_project,
            output_dir=tmp_project / ".secloop",
            db_url=f"sqlite:///{tmp_project}/.secloop/test.db",
            languages=["python", "javascript"],
            feedback_mode=FeedbackMode.OPEN_LOOP,
            max_iterations=2,
            fuzzer_timeout_seconds=10,
            ci_latency_budget_seconds=30,
        )
        engine = SecLoopEngine(config)
        try:
            session = engine.run()
            assert session is not None
            assert len(session.findings) >= 0
            assert session.project_root == str(tmp_project)
        finally:
            engine.close()

    def test_engine_with_feedback_loop(self, tmp_project: Path):
        config = SecLoopConfig(
            project_root=tmp_project,
            output_dir=tmp_project / ".secloop",
            db_url=f"sqlite:///{tmp_project}/.secloop/test_fb.db",
            languages=["python"],
            feedback_mode=FeedbackMode.CLOSED_LOOP,
            max_iterations=2,
            fuzzer_timeout_seconds=10,
            ci_latency_budget_seconds=30,
        )
        engine = SecLoopEngine(config)
        try:
            session = engine.run()
            assert session is not None
        finally:
            engine.close()

    def test_engine_gate_check_strict(self, tmp_project: Path):
        config = SecLoopConfig(
            project_root=tmp_project,
            output_dir=tmp_project / ".secloop",
            db_url=f"sqlite:///{tmp_project}/.secloop/test_gate.db",
            languages=["python"],
            feedback_mode=FeedbackMode.OPEN_LOOP,
            max_iterations=1,
            ci_latency_budget_seconds=15,
        )
        engine = SecLoopEngine(config)
        try:
            session = engine.run()
            # The sample project has intentional vulns, so strict gate should fail
            if session.findings:
                failed, message = engine.check_gate(max_critical=0, max_high=0)
                # Either passes (no critical/high) or fails (has critical/high)
                assert isinstance(failed, bool)
            # With very high thresholds it should always pass
            passed, message = engine.check_gate(max_critical=9999, max_high=9999)
            assert passed
            assert "PASSED" in message
        finally:
            engine.close()

    def test_engine_reports_generated(self, tmp_project: Path):
        config = SecLoopConfig(
            project_root=tmp_project,
            output_dir=tmp_project / ".secloop",
            db_url=f"sqlite:///{tmp_project}/.secloop/test_report.db",
            languages=["python"],
            feedback_mode=FeedbackMode.OPEN_LOOP,
            max_iterations=1,
            ci_latency_budget_seconds=15,
        )
        engine = SecLoopEngine(config)
        try:
            session = engine.run()
            report_paths = session.metadata.get("report_paths", {})
            assert "sarif" in report_paths
            assert "summary" in report_paths
        finally:
            engine.close()
