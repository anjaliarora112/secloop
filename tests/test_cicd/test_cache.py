"""Tests for analysis cache."""

from pathlib import Path

from secloop.cicd.cache import AnalysisCache


class TestAnalysisCache:
    def test_put_and_get(self, tmp_path: Path):
        cache = AnalysisCache(tmp_path / "cache")
        cache.put("key1", {"findings": 5, "coverage": 0.8})
        result = cache.get("key1")
        assert result is not None
        assert result["findings"] == 5

    def test_cache_miss(self, tmp_path: Path):
        cache = AnalysisCache(tmp_path / "cache")
        assert cache.get("nonexistent") is None

    def test_invalidate(self, tmp_path: Path):
        cache = AnalysisCache(tmp_path / "cache")
        cache.put("key1", {"data": "test"})
        assert cache.invalidate("key1")
        assert cache.get("key1") is None

    def test_clear(self, tmp_path: Path):
        cache = AnalysisCache(tmp_path / "cache")
        cache.put("a", {"x": 1})
        cache.put("b", {"y": 2})
        count = cache.clear()
        assert count == 2

    def test_content_hash(self, tmp_path: Path):
        cache = AnalysisCache(tmp_path / "cache")
        h1 = cache.content_hash("hello world")
        h2 = cache.content_hash("hello world")
        h3 = cache.content_hash("different content")
        assert h1 == h2
        assert h1 != h3

    def test_file_hash(self, tmp_path: Path):
        cache = AnalysisCache(tmp_path / "cache")
        test_file = tmp_path / "test.py"
        test_file.write_text("x = 1")
        h = cache.file_hash(test_file)
        assert isinstance(h, str)
        assert len(h) > 0

    def test_stats(self, tmp_path: Path):
        cache = AnalysisCache(tmp_path / "cache")
        cache.put("key1", {"data": 1})
        cache.get("key1")  # hit
        cache.get("missing")  # miss
        stats = cache.stats()
        assert stats["hits"] == 1
        assert stats["misses"] == 1
