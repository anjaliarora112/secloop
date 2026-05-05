"""Tests for coverage tracking."""

from pathlib import Path

from secloop.adaptive.coverage import CoverageTracker


class TestCoverageTracker:
    def test_merge_coverage(self):
        tracker = CoverageTracker()
        cov = tracker.merge("test.py", {1, 2, 3}, total_lines=10)
        assert len(cov.covered_lines) == 3
        assert cov.total_lines == 10
        assert cov.line_rate == 0.3

    def test_merge_incremental(self):
        tracker = CoverageTracker()
        tracker.merge("test.py", {1, 2}, total_lines=5)
        tracker.merge("test.py", {3, 4}, total_lines=5)
        data = tracker.files["test.py"]
        assert len(data.covered_lines) == 4

    def test_total_line_rate(self):
        tracker = CoverageTracker()
        tracker.merge("a.py", {1, 2, 3}, total_lines=10)
        tracker.merge("b.py", {1, 2, 3, 4, 5}, total_lines=10)
        assert tracker.total_line_rate() == 0.4

    def test_uncovered_lines(self):
        tracker = CoverageTracker()
        tracker.merge("test.py", {1, 3, 5}, total_lines=5)
        uncovered = tracker.uncovered_lines("test.py")
        assert uncovered == {2, 4}

    def test_coverage_delta(self):
        tracker = CoverageTracker()
        tracker.merge("test.py", {1, 2, 3}, total_lines=5)
        delta = tracker.coverage_delta("test.py", {3, 4, 5})
        assert delta == {4, 5}

    def test_coverage_delta_new_file(self):
        tracker = CoverageTracker()
        delta = tracker.coverage_delta("new.py", {1, 2, 3})
        assert delta == {1, 2, 3}

    def test_to_dict(self):
        tracker = CoverageTracker()
        tracker.merge("test.py", {1, 2}, total_lines=5)
        d = tracker.to_dict()
        assert "test.py" in d
        assert d["test.py"]["covered_lines"] == 2

    def test_load_cobertura(self, tmp_path: Path):
        xml_content = """<?xml version="1.0"?>
<coverage>
  <packages>
    <package name="test">
      <classes>
        <class filename="test.py">
          <lines>
            <line number="1" hits="1"/>
            <line number="2" hits="0"/>
            <line number="3" hits="1"/>
          </lines>
        </class>
      </classes>
    </package>
  </packages>
</coverage>"""
        xml_file = tmp_path / "coverage.xml"
        xml_file.write_text(xml_content)
        tracker = CoverageTracker()
        tracker.load_cobertura(xml_file)
        assert "test.py" in tracker.files
        assert 1 in tracker.files["test.py"].covered_lines
        assert 2 not in tracker.files["test.py"].covered_lines
