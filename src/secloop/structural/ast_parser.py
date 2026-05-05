"""Multi-language AST parsing via tree-sitter."""

from __future__ import annotations

import importlib
import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Abstract interface
# ---------------------------------------------------------------------------


class ASTVisitor(Protocol):
    """Protocol for walking parsed AST nodes."""

    def visit(
        self, node_type: str, text: str, start: tuple[int, int], end: tuple[int, int]
    ) -> None: ...


@dataclass
class ASTNode:
    """Language-agnostic AST node."""

    node_type: str
    text: str
    start_line: int
    start_col: int
    end_line: int
    end_col: int
    children: list[ASTNode] = field(default_factory=list)
    properties: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# tree-sitter based parser
# ---------------------------------------------------------------------------


class TreeSitterParser:
    """Wraps tree-sitter for language-agnostic AST extraction."""

    _parsers: dict[str, Any] = {}

    @classmethod
    def _get_language_module(cls, language: str) -> Any | None:
        """Attempt to import tree_sitter_<language>."""
        module_name = f"tree_sitter_{language}"
        try:
            return importlib.import_module(module_name)
        except ImportError:
            logger.debug("tree-sitter language pack not available: %s", module_name)
            return None

    @classmethod
    def parse(cls, source: str, language: str) -> ASTNode:
        """Parse *source* and return a generic ASTNode tree.

        Falls back to a line-based heuristic parser when tree-sitter
        grammars are unavailable.
        """
        lang_mod = cls._get_language_module(language)
        if lang_mod is None:
            return cls._fallback_parse(source, language)

        try:
            from tree_sitter import Language, Parser  # type: ignore[import-untyped]

            lang_obj = Language(lang_mod.language())
            parser = Parser(lang_obj)
            tree = parser.parse(source.encode())
            return cls._convert_node(tree.root_node)
        except Exception:
            logger.warning("tree-sitter parse failed for %s, using fallback", language)
            return cls._fallback_parse(source, language)

    @classmethod
    def _convert_node(cls, ts_node: Any) -> ASTNode:
        children = [cls._convert_node(c) for c in ts_node.children]
        return ASTNode(
            node_type=ts_node.type,
            text=ts_node.text.decode(errors="replace")
            if isinstance(ts_node.text, bytes)
            else str(ts_node.text),
            start_line=ts_node.start_point[0] + 1,
            start_col=ts_node.start_point[1],
            end_line=ts_node.end_point[0] + 1,
            end_col=ts_node.end_point[1],
            children=children,
        )

    @classmethod
    def _fallback_parse(cls, source: str, language: str) -> ASTNode:
        """Heuristic line-based parser for when tree-sitter is unavailable."""
        lines = source.splitlines()
        children: list[ASTNode] = []
        for i, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue
            node_type = _classify_line(stripped, language)
            children.append(
                ASTNode(
                    node_type=node_type,
                    text=stripped,
                    start_line=i,
                    start_col=0,
                    end_line=i,
                    end_col=len(line),
                )
            )
        return ASTNode(
            node_type="module",
            text="",
            start_line=1,
            start_col=0,
            end_line=len(lines),
            end_col=0,
            children=children,
        )


def _classify_line(line: str, language: str) -> str:
    """Simple heuristic to classify a source line."""
    classifiers: dict[str, list[tuple[str, str]]] = {
        "python": [
            ("def ", "function_definition"),
            ("class ", "class_definition"),
            ("import ", "import_statement"),
            ("from ", "import_statement"),
            ("return ", "return_statement"),
            ("if ", "if_statement"),
            ("for ", "for_statement"),
            ("while ", "while_statement"),
        ],
        "javascript": [
            ("function ", "function_declaration"),
            ("class ", "class_declaration"),
            ("import ", "import_declaration"),
            ("const ", "variable_declaration"),
            ("let ", "variable_declaration"),
            ("var ", "variable_declaration"),
            ("return ", "return_statement"),
            ("if ", "if_statement"),
        ],
        "java": [
            ("public ", "method_declaration"),
            ("private ", "method_declaration"),
            ("protected ", "method_declaration"),
            ("class ", "class_declaration"),
            ("import ", "import_declaration"),
            ("return ", "return_statement"),
        ],
        "go": [
            ("func ", "function_declaration"),
            ("type ", "type_declaration"),
            ("import ", "import_declaration"),
            ("return ", "return_statement"),
        ],
        "cpp": [
            ("class ", "class_specifier"),
            ("#include", "preproc_include"),
            ("return ", "return_statement"),
        ],
    }
    for prefix, kind in classifiers.get(language, classifiers["python"]):
        if line.startswith(prefix):
            return kind
    if "=" in line and not line.startswith("="):
        return "assignment"
    if "(" in line:
        return "call_expression"
    return "expression_statement"


def parse_file(path: Path, language: str) -> ASTNode:
    """Convenience: parse a file on disk."""
    source = path.read_text(errors="replace")
    return TreeSitterParser.parse(source, language)
