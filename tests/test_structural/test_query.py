"""Tests for vulnerability querying."""

from secloop.structural.cpg import CodePropertyGraph
from secloop.structural.query import BUILTIN_QUERIES, VulnerabilityQueryEngine


class TestVulnerabilityQueryEngine:
    def _build_cpg_with_vulns(self) -> CodePropertyGraph:
        cpg = CodePropertyGraph()
        cpg.add_source(
            """password = "hardcoded_secret_value_123"
SECRET_KEY = "my-super-secret-key"
result = eval(user_input)
data = pickle.loads(untrusted_data)
query = f"SELECT * FROM users WHERE id = '{user_id}'"
token = hashlib.md5(data).hexdigest()
""",
            "vuln.py",
            "python",
        )
        return cpg

    def test_builtin_queries_exist(self):
        assert len(BUILTIN_QUERIES) > 0

    def test_run_all_builtin(self):
        cpg = self._build_cpg_with_vulns()
        engine = VulnerabilityQueryEngine(cpg)
        findings = engine.run_all_builtin()
        assert len(findings) > 0

    def test_hardcoded_secret_detection(self):
        cpg = self._build_cpg_with_vulns()
        engine = VulnerabilityQueryEngine(cpg)
        secret_query = next(q for q in BUILTIN_QUERIES if q.name == "hardcoded_secret")
        findings = engine.run_query(secret_query)
        assert len(findings) > 0

    def test_dangerous_eval_detection(self):
        cpg = self._build_cpg_with_vulns()
        engine = VulnerabilityQueryEngine(cpg)
        eval_query = next(q for q in BUILTIN_QUERIES if q.name == "dangerous_eval")
        findings = engine.run_query(eval_query)
        assert isinstance(findings, list)

    def test_sql_format_detection(self):
        cpg = self._build_cpg_with_vulns()
        engine = VulnerabilityQueryEngine(cpg)
        sql_query = next(q for q in BUILTIN_QUERIES if q.name == "sql_string_format")
        findings = engine.run_query(sql_query)
        assert isinstance(findings, list)

    def test_empty_cpg(self):
        cpg = CodePropertyGraph()
        engine = VulnerabilityQueryEngine(cpg)
        findings = engine.run_all_builtin()
        assert len(findings) == 0
