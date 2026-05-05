"""Tests for the feedback loop controller."""

from secloop.core.models import AnalysisSession, FeedbackSignal, FeedbackSignalKind
from secloop.feedback.loop import FeedbackLoopController


class TestFeedbackLoopController:
    def test_run_empty_iteration(self):
        controller = FeedbackLoopController()
        session = AnalysisSession(project_root="/test")
        iteration = controller.run_iteration(session)
        assert iteration.iteration == 1
        assert iteration.signals_processed == 0

    def test_submit_and_process_signals(self):
        controller = FeedbackLoopController()
        session = AnalysisSession(project_root="/test")

        controller.submit_signal(
            FeedbackSignal(
                kind=FeedbackSignalKind.COVERAGE_INCREMENT,
                source="test",
                payload={"file_path": "test.py", "covered_lines": [1, 2, 3]},
            )
        )
        controller.submit_signal(
            FeedbackSignal(
                kind=FeedbackSignalKind.CRASH,
                source="fuzzer:test",
                payload={"file_path": "test.py"},
            )
        )

        iteration = controller.run_iteration(session)
        assert iteration.signals_processed == 2
        assert len(iteration.actions_taken) > 0

    def test_convergence_detection(self):
        controller = FeedbackLoopController()
        session = AnalysisSession(project_root="/test")

        for _ in range(3):
            controller.run_iteration(session)

        assert not controller.should_continue(session, max_iterations=10)

    def test_max_iterations(self):
        controller = FeedbackLoopController()
        session = AnalysisSession(project_root="/test")

        for _ in range(10):
            controller.submit_signal(
                FeedbackSignal(kind=FeedbackSignalKind.CRASH, source="test", payload={})
            )
            controller.run_iteration(session)

        assert not controller.should_continue(session, max_iterations=10)

    def test_model_version_increments(self):
        controller = FeedbackLoopController()
        session = AnalysisSession(project_root="/test")

        assert controller.model_version == 0
        controller.run_iteration(session)
        assert controller.model_version == 1
        controller.run_iteration(session)
        assert controller.model_version == 2
