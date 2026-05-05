"""Tests for mutation strategies."""

from secloop.adaptive.mutation import MutationEngine, MutationKind, MutationResult
from secloop.core.models import VulnerabilityClass


class TestMutationEngine:
    def test_bit_flip(self):
        engine = MutationEngine(seed=42)
        result = engine.mutate("hello", MutationKind.BIT_FLIP)
        assert isinstance(result, MutationResult)
        assert result.strategy == MutationKind.BIT_FLIP

    def test_byte_replace(self):
        engine = MutationEngine(seed=42)
        result = engine.mutate("test", MutationKind.BYTE_REPLACE)
        assert len(result.input_data) == len("test")

    def test_insert(self):
        engine = MutationEngine(seed=42)
        result = engine.mutate("abc", MutationKind.INSERT)
        assert len(result.input_data) > len("abc")

    def test_delete(self):
        engine = MutationEngine(seed=42)
        result = engine.mutate("abcdef", MutationKind.DELETE)
        assert len(result.input_data) < len("abcdef")

    def test_havoc(self):
        engine = MutationEngine(seed=42)
        result = engine.mutate("test input", MutationKind.HAVOC)
        assert isinstance(result.input_data, str)

    def test_dictionary_sql_injection(self):
        engine = MutationEngine(seed=42)
        result = engine.mutate(
            "user_input", MutationKind.DICTIONARY, VulnerabilityClass.SQL_INJECTION
        )
        assert isinstance(result.input_data, str)

    def test_boundary(self):
        engine = MutationEngine(seed=42)
        result = engine.mutate("anything", MutationKind.BOUNDARY)
        assert isinstance(result.input_data, str)

    def test_generate_security_inputs(self):
        engine = MutationEngine(seed=42)
        inputs = engine.generate_security_inputs(VulnerabilityClass.XSS, count=5)
        assert len(inputs) == 5
        for inp in inputs:
            assert isinstance(inp, MutationResult)

    def test_generate_sql_injection_inputs(self):
        engine = MutationEngine(seed=42)
        inputs = engine.generate_security_inputs(VulnerabilityClass.SQL_INJECTION, count=10)
        assert len(inputs) == 10

    def test_empty_input_mutation(self):
        engine = MutationEngine(seed=42)
        result = engine.mutate("", MutationKind.HAVOC)
        assert isinstance(result.input_data, str)

    def test_taint_guided(self):
        engine = MutationEngine(seed=42)
        result = engine.mutate(
            "base", MutationKind.TAINT_GUIDED, VulnerabilityClass.COMMAND_INJECTION
        )
        assert isinstance(result.input_data, str)
