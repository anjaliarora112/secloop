"""Language registry and file classification."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path


@dataclass(frozen=True)
class LanguageInfo:
    """Metadata for a supported language."""

    name: str
    extensions: frozenset[str]
    comment_prefix: str = "#"
    has_tree_sitter: bool = False


SUPPORTED_LANGUAGES: dict[str, LanguageInfo] = {
    "python": LanguageInfo(
        name="python",
        extensions=frozenset({".py", ".pyi"}),
        comment_prefix="#",
        has_tree_sitter=True,
    ),
    "javascript": LanguageInfo(
        name="javascript",
        extensions=frozenset({".js", ".jsx", ".mjs", ".cjs"}),
        comment_prefix="//",
        has_tree_sitter=True,
    ),
    "typescript": LanguageInfo(
        name="typescript",
        extensions=frozenset({".ts", ".tsx"}),
        comment_prefix="//",
        has_tree_sitter=True,
    ),
    "java": LanguageInfo(
        name="java",
        extensions=frozenset({".java"}),
        comment_prefix="//",
        has_tree_sitter=True,
    ),
    "go": LanguageInfo(
        name="go",
        extensions=frozenset({".go"}),
        comment_prefix="//",
        has_tree_sitter=True,
    ),
    "cpp": LanguageInfo(
        name="cpp",
        extensions=frozenset({".cpp", ".cc", ".cxx", ".c", ".h", ".hpp", ".hxx"}),
        comment_prefix="//",
        has_tree_sitter=True,
    ),
    "rust": LanguageInfo(
        name="rust",
        extensions=frozenset({".rs"}),
        comment_prefix="//",
        has_tree_sitter=True,
    ),
    "ruby": LanguageInfo(
        name="ruby",
        extensions=frozenset({".rb"}),
        comment_prefix="#",
        has_tree_sitter=True,
    ),
    "php": LanguageInfo(
        name="php",
        extensions=frozenset({".php"}),
        comment_prefix="//",
        has_tree_sitter=True,
    ),
    "csharp": LanguageInfo(
        name="csharp",
        extensions=frozenset({".cs"}),
        comment_prefix="//",
        has_tree_sitter=True,
    ),
    "kotlin": LanguageInfo(
        name="kotlin",
        extensions=frozenset({".kt", ".kts"}),
        comment_prefix="//",
        has_tree_sitter=False,
    ),
    "swift": LanguageInfo(
        name="swift",
        extensions=frozenset({".swift"}),
        comment_prefix="//",
        has_tree_sitter=False,
    ),
}

_EXTENSION_MAP: dict[str, str] = {}
for lang_name, info in SUPPORTED_LANGUAGES.items():
    for ext in info.extensions:
        _EXTENSION_MAP[ext] = lang_name


class LanguageRegistry:
    """Detects and manages languages in a polyglot project."""

    def __init__(self, enabled_languages: list[str] | None = None) -> None:
        self.enabled = (
            set(enabled_languages) if enabled_languages else set(SUPPORTED_LANGUAGES.keys())
        )

    def detect_language(self, path: Path) -> str | None:
        ext = path.suffix.lower()
        lang = _EXTENSION_MAP.get(ext)
        if lang and lang in self.enabled:
            return lang
        return None

    def scan_directory(
        self, root: Path, exclude_dirs: set[str] | None = None
    ) -> dict[str, list[Path]]:
        """Scan a directory and group source files by language."""
        exclude = exclude_dirs or {
            ".git",
            "node_modules",
            "__pycache__",
            ".venv",
            "venv",
            "vendor",
            "dist",
            "build",
            ".secloop",
            ".tox",
            ".mypy_cache",
            ".pytest_cache",
            "target",
            "bin",
            "obj",
        }

        result: dict[str, list[Path]] = {}
        for path in root.rglob("*"):
            if any(part in exclude for part in path.parts):
                continue
            if not path.is_file():
                continue
            lang = self.detect_language(path)
            if lang:
                result.setdefault(lang, []).append(path)

        return result

    def get_info(self, language: str) -> LanguageInfo | None:
        return SUPPORTED_LANGUAGES.get(language)

    def project_languages(self, root: Path) -> list[str]:
        """Detect which languages are used in a project."""
        scanned = self.scan_directory(root)
        return sorted(scanned.keys())
