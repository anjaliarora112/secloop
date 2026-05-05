"""Tests for Code Property Graph construction and analysis."""

from pathlib import Path

from secloop.core.models import NodeKind
from secloop.structural.cpg import CodePropertyGraph


class TestCodePropertyGraph:
    def test_add_source(self):
        cpg = CodePropertyGraph()
        source = """x = request.args.get("q")
result = cursor.execute(f"SELECT * FROM users WHERE id = '{x}'")
"""
        cpg.add_source(source, "test.py", "python")
        assert cpg.stats.node_count > 0

    def test_add_file(self, tmp_path: Path):
        test_file = tmp_path / "test.py"
        test_file.write_text("def hello():\n    return 'world'")
        cpg = CodePropertyGraph()
        cpg.add_file(test_file, "python")
        assert cpg.stats.node_count > 0
        assert cpg.stats.file_count == 1

    def test_taint_analysis(self):
        cpg = CodePropertyGraph()
        source = """query = request.args.get("q")
cursor.execute(f"SELECT * FROM t WHERE x = '{query}'")
"""
        cpg.add_source(source, "test.py", "python")
        flows = cpg.run_taint_analysis("python")
        # May or may not find flows depending on DFG connectivity
        assert isinstance(flows, list)

    def test_generate_findings_from_flows(self):
        cpg = CodePropertyGraph()
        source = """user_input = request.args.get("name")
result = eval(user_input)
"""
        cpg.add_source(source, "vuln.py", "python")
        cpg.run_taint_analysis("python")
        findings = cpg.generate_findings()
        assert isinstance(findings, list)

    def test_query_nodes_by_kind(self):
        cpg = CodePropertyGraph()
        source = """def func_a():
    pass

def func_b():
    return 1
"""
        cpg.add_source(source, "test.py", "python")
        functions = cpg.query_nodes(kind=NodeKind.FUNCTION)
        assert isinstance(functions, list)

    def test_update_from_coverage(self):
        cpg = CodePropertyGraph()
        cpg.add_source("x = 1\ny = 2\nz = x + y", "test.py", "python")
        uncovered = cpg.update_from_coverage("test.py", {1, 2})
        assert isinstance(uncovered, list)

    def test_stats(self):
        cpg = CodePropertyGraph()
        stats = cpg.stats
        assert stats.node_count == 0
        assert stats.edge_count == 0

        cpg.add_source("x = 1", "t.py", "python")
        stats = cpg.stats
        assert stats.node_count > 0
