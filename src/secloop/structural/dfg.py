"""Data-flow graph construction from AST nodes."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import networkx as nx  # type: ignore[import-untyped]

from secloop.core.models import EdgeKind, GraphEdge, GraphNode, NodeKind

if TYPE_CHECKING:
    from secloop.structural.ast_parser import ASTNode


@dataclass
class DefUseChain:
    """Tracks definition-use pairs for a single variable."""

    variable: str
    definitions: list[str] = field(default_factory=list)
    uses: list[str] = field(default_factory=list)


class DFGBuilder:
    """Builds a data-flow graph tracking variable definitions and uses."""

    _assign_patterns: dict[str, re.Pattern[str]] = {
        "python": re.compile(r"^(\w+)\s*="),
        "javascript": re.compile(r"(?:const|let|var)\s+(\w+)\s*="),
        "java": re.compile(r"(?:\w+\s+)+(\w+)\s*="),
        "go": re.compile(r"(\w+)\s*:?="),
        "cpp": re.compile(r"(?:\w+[\s*&]+)(\w+)\s*="),
    }

    def __init__(self) -> None:
        self._counter = 0

    def _next_id(self) -> str:
        self._counter += 1
        return f"dfg_{self._counter}"

    def build(self, ast_root: ASTNode, file_path: str = "", language: str = "python") -> nx.DiGraph:
        graph = nx.DiGraph()
        definitions: dict[str, str] = {}

        for child in ast_root.children:
            node_id = self._next_id()
            graph.add_node(
                node_id,
                data=GraphNode(
                    id=node_id,
                    kind=_classify_dfg_node(child.node_type),
                    name=child.text[:80],
                    file_path=file_path,
                    start_line=child.start_line,
                    end_line=child.end_line,
                    language=language,
                ),
            )

            defined_var = self._extract_definition(child.text, language)
            if defined_var:
                if defined_var in definitions:
                    graph.add_edge(
                        definitions[defined_var],
                        node_id,
                        data=GraphEdge(
                            source=definitions[defined_var],
                            target=node_id,
                            kind=EdgeKind.DFG_DEF,
                            properties={"variable": defined_var},
                        ),
                    )
                definitions[defined_var] = node_id

            used_vars = self._extract_uses(child.text, language, definitions)
            for var_name in used_vars:
                if var_name in definitions:
                    graph.add_edge(
                        definitions[var_name],
                        node_id,
                        data=GraphEdge(
                            source=definitions[var_name],
                            target=node_id,
                            kind=EdgeKind.DFG_USE,
                            properties={"variable": var_name},
                        ),
                    )

        return graph

    def _extract_definition(self, text: str, language: str) -> str | None:
        pattern = self._assign_patterns.get(language, self._assign_patterns["python"])
        m = pattern.match(text.strip())
        return m.group(1) if m else None

    def _extract_uses(self, text: str, language: str, known_vars: dict[str, str]) -> list[str]:
        used: list[str] = []
        for var in known_vars:
            if re.search(rf"\b{re.escape(var)}\b", text):
                defined = self._extract_definition(text, language)
                if defined != var:
                    used.append(var)
        return used


def _classify_dfg_node(ast_type: str) -> NodeKind:
    if "assignment" in ast_type or "declaration" in ast_type:
        return NodeKind.ASSIGNMENT
    if "call" in ast_type:
        return NodeKind.CALL
    if "return" in ast_type:
        return NodeKind.RETURN
    return NodeKind.EXPRESSION
