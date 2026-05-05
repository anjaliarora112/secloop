"""Tests for language registry."""

from pathlib import Path

from secloop.polyglot.registry import LanguageRegistry


class TestLanguageRegistry:
    def test_detect_python(self):
        registry = LanguageRegistry()
        assert registry.detect_language(Path("app.py")) == "python"
        assert registry.detect_language(Path("types.pyi")) == "python"

    def test_detect_javascript(self):
        registry = LanguageRegistry()
        assert registry.detect_language(Path("index.js")) == "javascript"
        assert registry.detect_language(Path("App.jsx")) == "javascript"

    def test_detect_java(self):
        registry = LanguageRegistry()
        assert registry.detect_language(Path("Main.java")) == "java"

    def test_detect_go(self):
        registry = LanguageRegistry()
        assert registry.detect_language(Path("main.go")) == "go"

    def test_detect_cpp(self):
        registry = LanguageRegistry()
        assert registry.detect_language(Path("main.cpp")) == "cpp"
        assert registry.detect_language(Path("util.h")) == "cpp"

    def test_unknown_extension(self):
        registry = LanguageRegistry()
        assert registry.detect_language(Path("data.xyz")) is None

    def test_enabled_filter(self):
        registry = LanguageRegistry(enabled_languages=["python"])
        assert registry.detect_language(Path("app.py")) == "python"
        assert registry.detect_language(Path("app.js")) is None

    def test_scan_directory(self, tmp_path: Path):
        (tmp_path / "app.py").write_text("x = 1")
        (tmp_path / "utils.py").write_text("y = 2")
        (tmp_path / "index.js").write_text("const x = 1;")
        (tmp_path / "data.txt").write_text("not code")

        registry = LanguageRegistry()
        result = registry.scan_directory(tmp_path)
        assert "python" in result
        assert len(result["python"]) == 2
        assert "javascript" in result

    def test_scan_excludes_dirs(self, tmp_path: Path):
        (tmp_path / "app.py").write_text("x = 1")
        nm = tmp_path / "node_modules"
        nm.mkdir()
        (nm / "lib.js").write_text("module.exports = {};")

        registry = LanguageRegistry()
        result = registry.scan_directory(tmp_path)
        js_files = result.get("javascript", [])
        assert all("node_modules" not in str(f) for f in js_files)

    def test_project_languages(self, tmp_path: Path):
        (tmp_path / "app.py").write_text("x = 1")
        (tmp_path / "main.go").write_text("package main")

        registry = LanguageRegistry()
        langs = registry.project_languages(tmp_path)
        assert "python" in langs
        assert "go" in langs
