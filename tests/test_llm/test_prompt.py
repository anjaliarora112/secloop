"""Tests for prompt builder."""

from secloop.core.models import (
    CoverageData,
    TaintFlow,
    TaintSink,
    TaintSource,
    VulnerabilityClass,
)
from secloop.llm.prompt import PromptBuilder


class TestPromptBuilder:
    def test_basic_prompt(self):
        builder = PromptBuilder()
        prompt = builder.build_test_generation_prompt(
            source_code="def hello(): return 'world'",
            file_path="test.py",
            language="python",
        )
        assert "hello" in prompt
        assert "test.py" in prompt

    def test_prompt_with_taint_flows(self):
        builder = PromptBuilder()
        flow = TaintFlow(
            source=TaintSource(node_id="n1", label="request.args", source_type="http_param"),
            sink=TaintSink(node_id="n2", label="cursor.execute(", sink_type="sql_exec"),
            path=["n1", "n2"],
            vulnerability_class=VulnerabilityClass.SQL_INJECTION,
        )
        prompt = builder.build_test_generation_prompt(
            source_code="def query(x): cursor.execute(x)",
            file_path="db.py",
            taint_flows=[flow],
        )
        assert "sql_injection" in prompt
        assert "request.args" in prompt

    def test_prompt_with_coverage(self):
        builder = PromptBuilder()
        coverage = CoverageData(
            file_path="test.py",
            covered_lines={1, 2, 3},
            total_lines=10,
        )
        prompt = builder.build_test_generation_prompt(
            source_code="x = 1",
            file_path="test.py",
            coverage=coverage,
        )
        assert "Coverage" in prompt

    def test_prompt_with_vuln_classes(self):
        builder = PromptBuilder()
        prompt = builder.build_test_generation_prompt(
            source_code="x = eval(input())",
            file_path="eval.py",
            vulnerability_classes=[VulnerabilityClass.COMMAND_INJECTION],
        )
        assert "command_injection" in prompt

    def test_oracle_synthesis_prompt(self):
        builder = PromptBuilder()
        prompt = builder.build_oracle_synthesis_prompt(
            source_code="def process(data): return eval(data)",
            language="python",
        )
        assert "oracle" in prompt.lower() or "assertion" in prompt.lower()
