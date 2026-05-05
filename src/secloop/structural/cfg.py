"""Control-flow graph construction from AST nodes."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import networkx as nx  # type: ignore[import-untyped]

from secloop.core.models import EdgeKind, GraphEdge, GraphNode, NodeKind

if TYPE_CHECKING:
    from secloop.structural.ast_parser import ASTNode


@dataclass
class CFGBlock:
    """A basic block in a control-flow graph."""

    block_id: str
    statements: list[ASTNode] = field(default_factory=list)
    start_line: int = 0
    end_line: int = 0
    is_entry: bool = False
    is_exit: bool = False


class CFGBuilder:
    """Builds a control-flow graph from an AST tree."""

    _branch_types = frozenset(
        {
            "if_statement",
            "if",
            "elif",
            "for_statement",
            "for",
            "while_statement",
            "while",
            "switch_statement",
            "switch",
            "try_statement",
            "try",
        }
    )

    def __init__(self) -> None:
        self._counter = 0

    def _next_id(self) -> str:
        self._counter += 1
        return f"bb_{self._counter}"

    def build(self, ast_root: ASTNode, file_path: str = "", language: str = "") -> nx.DiGraph:
        """Return a networkx DiGraph representing the CFG."""
        graph = nx.DiGraph()
        entry_id = self._next_id()
        exit_id = self._next_id()

        graph.add_node(
            entry_id,
            data=GraphNode(
                id=entry_id,
                kind=NodeKind.FUNCTION,
                name="__entry__",
                file_path=file_path,
                language=language,
            ),
        )
        graph.add_node(
            exit_id,
            data=GraphNode(
                id=exit_id,
                kind=NodeKind.RETURN,
                name="__exit__",
                file_path=file_path,
                language=language,
            ),
        )

        prev_ids = [entry_id]

        for child in ast_root.children:
            block_id = self._next_id()
            kind = _ast_type_to_node_kind(child.node_type)
            graph.add_node(
                block_id,
                data=GraphNode(
                    id=block_id,
                    kind=kind,
                    name=child.text[:80],
                    file_path=file_path,
                    start_line=child.start_line,
                    end_line=child.end_line,
                    language=language,
                ),
            )
            for pid in prev_ids:
                edge_kind = EdgeKind.CFG_NEXT
                graph.add_edge(
                    pid, block_id, data=GraphEdge(source=pid, target=block_id, kind=edge_kind)
                )

            if child.node_type in self._branch_types:
                true_id = self._next_id()
                false_id = self._next_id()
                graph.add_node(
                    true_id,
                    data=GraphNode(
                        id=true_id,
                        kind=NodeKind.BRANCH,
                        name="true_branch",
                        file_path=file_path,
                        start_line=child.start_line,
                        language=language,
                    ),
                )
                graph.add_node(
                    false_id,
                    data=GraphNode(
                        id=false_id,
                        kind=NodeKind.BRANCH,
                        name="false_branch",
                        file_path=file_path,
                        start_line=child.start_line,
                        language=language,
                    ),
                )
                graph.add_edge(
                    block_id,
                    true_id,
                    data=GraphEdge(source=block_id, target=true_id, kind=EdgeKind.CFG_TRUE),
                )
                graph.add_edge(
                    block_id,
                    false_id,
                    data=GraphEdge(source=block_id, target=false_id, kind=EdgeKind.CFG_FALSE),
                )
                prev_ids = [true_id, false_id]
            elif child.node_type in ("return_statement", "return"):
                graph.add_edge(
                    block_id,
                    exit_id,
                    data=GraphEdge(source=block_id, target=exit_id, kind=EdgeKind.CFG_NEXT),
                )
                prev_ids = []
            else:
                prev_ids = [block_id]

        for pid in prev_ids:
            graph.add_edge(
                pid, exit_id, data=GraphEdge(source=pid, target=exit_id, kind=EdgeKind.CFG_NEXT)
            )

        return graph


def _ast_type_to_node_kind(ast_type: str) -> NodeKind:
    mapping: dict[str, NodeKind] = {
        "function_definition": NodeKind.FUNCTION,
        "function_declaration": NodeKind.FUNCTION,
        "method_declaration": NodeKind.METHOD,
        "class_definition": NodeKind.CLASS,
        "class_declaration": NodeKind.CLASS,
        "import_statement": NodeKind.IMPORT,
        "import_declaration": NodeKind.IMPORT,
        "return_statement": NodeKind.RETURN,
        "if_statement": NodeKind.BRANCH,
        "for_statement": NodeKind.LOOP,
        "while_statement": NodeKind.LOOP,
        "variable_declaration": NodeKind.VARIABLE,
        "assignment": NodeKind.ASSIGNMENT,
        "call_expression": NodeKind.CALL,
    }
    return mapping.get(ast_type, NodeKind.EXPRESSION)
