"""Tests for LLM test generator (template fallback mode)."""

import pytest

from secloop.config import SecLoopConfig
from secloop.core.models import VulnerabilityClass
from secloop.llm.generator import LLMTestGenerator


class TestLLMTestGenerator:
    @pytest.mark.asyncio
    async def test_generate_without_api_key(self):
        config = SecLoopConfig(llm_api_key="")
        generator = LLMTestGenerator(config)
        try:
            test = await generator.generate_test(
                source_code="def search(q): cursor.execute(f'SELECT * WHERE x={q}')",
                file_path="db.py",
                function_name="search",
                vulnerability_classes=[VulnerabilityClass.SQL_INJECTION],
            )
            assert test.source_code
            assert test.language == "python"
            assert test.generation_round == 1
        finally:
            await generator.close()

    @pytest.mark.asyncio
    async def test_generate_xss_test(self):
        config = SecLoopConfig(llm_api_key="")
        generator = LLMTestGenerator(config)
        try:
            test = await generator.generate_test(
                source_code="def render(data): return f'<div>{data}</div>'",
                file_path="template.py",
                function_name="render",
                vulnerability_classes=[VulnerabilityClass.XSS],
            )
            assert "xss" in test.source_code.lower() or "script" in test.source_code.lower()
        finally:
            await generator.close()

    @pytest.mark.asyncio
    async def test_refine_test(self):
        config = SecLoopConfig(llm_api_key="")
        generator = LLMTestGenerator(config)
        try:
            original = await generator.generate_test(
                source_code="def func(x): return x",
                file_path="test.py",
                function_name="func",
            )
            refined = await generator.refine_test(
                original_test=original,
                feedback="Test passed but coverage is low",
            )
            assert refined.generation_round == 2
        finally:
            await generator.close()

    @pytest.mark.asyncio
    async def test_generate_oracle_assertions(self):
        config = SecLoopConfig(llm_api_key="")
        generator = LLMTestGenerator(config)
        try:
            assertions = await generator.generate_oracle_assertions(
                source_code="def login(user, pw): return db.check(user, pw)",
            )
            assert isinstance(assertions, list)
        finally:
            await generator.close()
