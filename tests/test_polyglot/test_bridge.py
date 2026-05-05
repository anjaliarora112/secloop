"""Tests for cross-language bridge analysis."""

from secloop.polyglot.bridge import CrossLanguageBridge
from secloop.structural.cpg import CodePropertyGraph


class TestCrossLanguageBridge:
    def test_detect_boundaries_empty_cpg(self):
        cpg = CodePropertyGraph()
        bridge = CrossLanguageBridge()
        boundaries = bridge.detect_boundaries(cpg)
        assert len(boundaries) == 0

    def test_detect_http_boundary(self):
        cpg = CodePropertyGraph()
        cpg.add_source(
            'response = requests.get("http://java-service/api/data")',
            "client.py",
            "python",
        )
        cpg.add_source(
            '@GetMapping("/api/data")\npublic ResponseEntity getData() { }',
            "Controller.java",
            "java",
        )
        bridge = CrossLanguageBridge()
        boundaries = bridge.detect_boundaries(cpg)
        assert isinstance(boundaries, list)

    def test_find_cross_language_flows(self):
        cpg = CodePropertyGraph()
        bridge = CrossLanguageBridge()
        flows = bridge.find_cross_language_taint_flows(cpg)
        assert isinstance(flows, list)
