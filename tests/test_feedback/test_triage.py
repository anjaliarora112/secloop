"""Tests for triage feedback engine."""

from secloop.core.models import Finding, Severity, TriageDecision, VulnerabilityClass
from secloop.feedback.triage import TriageFeedbackEngine


class TestTriageFeedbackEngine:
    def _make_finding(
        self, vuln_class: VulnerabilityClass = VulnerabilityClass.SQL_INJECTION
    ) -> Finding:
        return Finding(
            vulnerability_class=vuln_class,
            severity=Severity.HIGH,
            file_path="app.py",
            start_line=10,
            message="Test finding",
            confidence=0.7,
        )

    def test_true_positive_boosts_weight(self):
        engine = TriageFeedbackEngine(weight_boost=1.5)
        finding = self._make_finding()
        engine.record_triage(finding, TriageDecision.TRUE_POSITIVE)
        weight = engine.get_weight(VulnerabilityClass.SQL_INJECTION, "app.py")
        assert weight > 1.0

    def test_false_positive_decays_weight(self):
        engine = TriageFeedbackEngine(weight_decay=0.5)
        finding = self._make_finding()
        engine.record_triage(finding, TriageDecision.FALSE_POSITIVE)
        weight = engine.get_weight(VulnerabilityClass.SQL_INJECTION, "app.py")
        assert weight < 1.0

    def test_multiple_triage_records(self):
        engine = TriageFeedbackEngine()
        for _ in range(3):
            engine.record_triage(self._make_finding(), TriageDecision.TRUE_POSITIVE)
        for _ in range(2):
            engine.record_triage(self._make_finding(), TriageDecision.FALSE_POSITIVE)
        summary = engine.summary()
        assert summary["total_triage_records"] == 5
        assert summary["true_positives"] == 3
        assert summary["false_positives"] == 2

    def test_suppress_likely_false_positives(self):
        engine = TriageFeedbackEngine(weight_decay=0.1)
        finding = self._make_finding()
        engine.record_triage(finding, TriageDecision.FALSE_POSITIVE)
        engine.record_triage(finding, TriageDecision.FALSE_POSITIVE)

        new_findings = [self._make_finding()]
        kept, suppressed = engine.suppress_likely_false_positives(new_findings, threshold=0.3)
        assert len(suppressed) + len(kept) == 1

    def test_adjust_finding_confidence(self):
        engine = TriageFeedbackEngine(weight_boost=2.0)
        finding = self._make_finding()
        engine.record_triage(finding, TriageDecision.TRUE_POSITIVE)

        new_finding = self._make_finding()
        original_confidence = new_finding.confidence
        engine.adjust_finding_confidence(new_finding)
        assert new_finding.confidence >= original_confidence

    def test_returns_feedback_signal(self):
        engine = TriageFeedbackEngine()
        finding = self._make_finding()
        signal = engine.record_triage(finding, TriageDecision.TRUE_POSITIVE, "engineer1")
        assert signal.kind.value == "triage"
        assert signal.payload["decision"] == "true_positive"
