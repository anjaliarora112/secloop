"""Code Property Graph: unified AST + CFG + DFG + taint overlay."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING

import networkx as nx  # type: ignore[import-untyped]

from secloop.core.models import (
    EdgeKind,
    Finding,
    GraphEdge,
    GraphNode,
    NodeKind,
    Severity,
    TaintFlow,
    VulnerabilityClass,
)
from secloop.structural.ast_parser import ASTNode, TreeSitterParser, parse_file
from secloop.structural.cfg import CFGBuilder
from secloop.structural.dfg import DFGBuilder
from secloop.structural.taint import LANGUAGE_TAINT_SPECS, TaintAnalyser

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)


@dataclass
class CPGStats:
    """Summary statistics for a CPG."""

    node_count: int = 0
    edge_count: int = 0
    file_count: int = 0
    taint_flows: int = 0
    findings: int = 0


class CodePropertyGraph:
    """Unified graph merging AST, CFG, and DFG layers with taint overlays.

    This is the core structural representation in SecLoop, directly addressing
    Challenge 1 (Semantically Guided Adaptive Testing) from the survey.
    """

    def __init__(self) -> None:
        self.graph: nx.DiGraph = nx.DiGraph()
        self.taint_flows: list[TaintFlow] = []
        self.findings: list[Finding] = []
        self._file_asts: dict[str, ASTNode] = {}
        self._cfg_builder = CFGBuilder()
        self._dfg_builder = DFGBuilder()

    @property
    def stats(self) -> CPGStats:
        return CPGStats(
            node_count=self.graph.number_of_nodes(),
            edge_count=self.graph.number_of_edges(),
            file_count=len(self._file_asts),
            taint_flows=len(self.taint_flows),
            findings=len(self.findings),
        )

    # ------------------------------------------------------------------
    # Building
    # ------------------------------------------------------------------

    def add_file(self, path: Path, language: str) -> None:
        """Parse a file and merge its AST/CFG/DFG into the CPG."""
        try:
            ast_root = parse_file(path, language)
        except Exception:
            logger.warning("Failed to parse %s", path)
            return

        file_key = str(path)
        self._file_asts[file_key] = ast_root

        self._merge_ast(ast_root, file_key, language)

        cfg = self._cfg_builder.build(ast_root, file_key, language)
        self._merge_subgraph(cfg)

        dfg = self._dfg_builder.build(ast_root, file_key, language)
        self._merge_subgraph(dfg)

    def add_source(self, source: str, file_path: str, language: str) -> None:
        """Parse source string and merge into the CPG."""
        ast_root = TreeSitterParser.parse(source, language)
        self._file_asts[file_path] = ast_root
        self._merge_ast(ast_root, file_path, language)

        cfg = self._cfg_builder.build(ast_root, file_path, language)
        self._merge_subgraph(cfg)

        dfg = self._dfg_builder.build(ast_root, file_path, language)
        self._merge_subgraph(dfg)

    def run_taint_analysis(self, language: str = "python") -> list[TaintFlow]:
        """Run taint analysis over the DFG layer and add taint edges."""
        spec = LANGUAGE_TAINT_SPECS.get(language)
        analyser = TaintAnalyser(spec=spec, language=language)

        dfg_subgraph = nx.DiGraph()
        for u, v, data in self.graph.edges(data=True):
            edge_data = data.get("data")
            if (
                edge_data is not None
                and hasattr(edge_data, "kind")
                and edge_data.kind in (EdgeKind.DFG_DEF, EdgeKind.DFG_USE)
            ):
                if u not in dfg_subgraph:
                    dfg_subgraph.add_node(u, **self.graph.nodes[u])
                if v not in dfg_subgraph:
                    dfg_subgraph.add_node(v, **self.graph.nodes[v])
                dfg_subgraph.add_edge(u, v, **data)

        flows = analyser.analyse(dfg_subgraph)
        self.taint_flows.extend(flows)

        for flow in flows:
            for i in range(len(flow.path) - 1):
                src, tgt = flow.path[i], flow.path[i + 1]
                if src in self.graph and tgt in self.graph:
                    self.graph.add_edge(
                        src,
                        tgt,
                        data=GraphEdge(
                            source=src,
                            target=tgt,
                            kind=EdgeKind.TAINT_FLOW,
                            properties={
                                "flow_id": flow.id,
                                "vuln_class": flow.vulnerability_class.value,
                                "sanitized": flow.is_sanitized,
                            },
                        ),
                    )

        return flows

    def generate_findings(self) -> list[Finding]:
        """Convert unsanitized taint flows into security findings."""
        new_findings: list[Finding] = []
        for flow in self.taint_flows:
            if flow.is_sanitized:
                continue

            sink_node = self.graph.nodes.get(flow.sink.node_id, {}).get("data")
            file_path = ""
            start_line = 0
            if sink_node is not None and hasattr(sink_node, "file_path"):
                file_path = sink_node.file_path
                start_line = sink_node.start_line

            finding = Finding(
                vulnerability_class=flow.vulnerability_class,
                severity=_vuln_class_severity(flow.vulnerability_class),
                file_path=file_path,
                start_line=start_line,
                message=(
                    f"Unsanitized taint flow from {flow.source.label} "
                    f"({flow.source.source_type}) to {flow.sink.label} "
                    f"({flow.sink.sink_type})"
                ),
                confidence=0.7,
                taint_flow=flow,
                evidence={"path_length": len(flow.path)},
            )
            new_findings.append(finding)

        self.findings.extend(new_findings)
        return new_findings

    # ------------------------------------------------------------------
    # Querying
    # ------------------------------------------------------------------

    def query_nodes(
        self, kind: NodeKind | None = None, language: str | None = None
    ) -> list[GraphNode]:
        """Return nodes matching optional filters."""
        results: list[GraphNode] = []
        for _, attrs in self.graph.nodes(data=True):
            data = attrs.get("data")
            if data is None:
                continue
            if kind is not None and hasattr(data, "kind") and data.kind != kind:
                continue
            if language is not None and hasattr(data, "language") and data.language != language:
                continue
            results.append(data)
        return results

    def get_callers(self, node_id: str) -> list[str]:
        return [u for u, _ in self.graph.in_edges(node_id)]

    def get_callees(self, node_id: str) -> list[str]:
        return [v for _, v in self.graph.out_edges(node_id)]

    def get_taint_reachable(self, node_id: str) -> set[str]:
        """Return all nodes reachable via taint edges from *node_id*."""
        reachable: set[str] = set()
        taint_graph = nx.DiGraph()
        for u, v, data in self.graph.edges(data=True):
            edge_data = data.get("data")
            if (
                edge_data is not None
                and hasattr(edge_data, "kind")
                and edge_data.kind == EdgeKind.TAINT_FLOW
            ):
                taint_graph.add_edge(u, v)
        if node_id in taint_graph:
            reachable = set(nx.descendants(taint_graph, node_id))
        return reachable

    def subgraph_for_file(self, file_path: str) -> nx.DiGraph:
        """Extract a sub-CPG for a single file."""
        node_ids = [
            nid
            for nid, attrs in self.graph.nodes(data=True)
            if attrs.get("data") is not None
            and hasattr(attrs["data"], "file_path")
            and attrs["data"].file_path == file_path
        ]
        return self.graph.subgraph(node_ids).copy()

    # ------------------------------------------------------------------
    # Incremental update (Challenge 2: closed-loop feedback)
    # ------------------------------------------------------------------

    def update_from_coverage(self, file_path: str, covered_lines: set[int]) -> list[str]:
        """Mark CPG nodes as covered; return IDs of uncovered security-sensitive nodes."""
        uncovered_sensitive: list[str] = []
        for nid, attrs in self.graph.nodes(data=True):
            data = attrs.get("data")
            if data is None or not hasattr(data, "file_path"):
                continue
            if data.file_path != file_path:
                continue
            is_covered = data.start_line in covered_lines
            data.properties["covered"] = is_covered
            if not is_covered and self._is_security_sensitive(nid):
                uncovered_sensitive.append(nid)
        return uncovered_sensitive

    def _is_security_sensitive(self, node_id: str) -> bool:
        """Check if a node participates in any taint flow."""
        return any(node_id in flow.path for flow in self.taint_flows)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _merge_ast(self, ast_root: ASTNode, file_path: str, language: str) -> str:
        root_id = f"ast_{file_path}_{ast_root.start_line}"
        self.graph.add_node(
            root_id,
            data=GraphNode(
                id=root_id,
                kind=NodeKind.MODULE,
                name=file_path,
                file_path=file_path,
                start_line=ast_root.start_line,
                end_line=ast_root.end_line,
                language=language,
            ),
        )
        for child in ast_root.children:
            child_id = self._add_ast_node(child, file_path, language)
            self.graph.add_edge(
                root_id,
                child_id,
                data=GraphEdge(source=root_id, target=child_id, kind=EdgeKind.AST_CHILD),
            )
        return root_id

    def _add_ast_node(self, node: ASTNode, file_path: str, language: str) -> str:
        node_id = f"ast_{file_path}_{node.start_line}_{node.node_type}"
        self.graph.add_node(
            node_id,
            data=GraphNode(
                id=node_id,
                kind=_ast_to_node_kind(node.node_type),
                name=node.text[:80],
                file_path=file_path,
                start_line=node.start_line,
                end_line=node.end_line,
                language=language,
            ),
        )
        for child in node.children:
            child_id = self._add_ast_node(child, file_path, language)
            self.graph.add_edge(
                node_id,
                child_id,
                data=GraphEdge(source=node_id, target=child_id, kind=EdgeKind.AST_CHILD),
            )
        return node_id

    def _merge_subgraph(self, subgraph: nx.DiGraph) -> None:
        for nid, attrs in subgraph.nodes(data=True):
            if nid not in self.graph:
                self.graph.add_node(nid, **attrs)
        for u, v, attrs in subgraph.edges(data=True):
            self.graph.add_edge(u, v, **attrs)


def _ast_to_node_kind(ast_type: str) -> NodeKind:
    mapping: dict[str, NodeKind] = {
        "function_definition": NodeKind.FUNCTION,
        "function_declaration": NodeKind.FUNCTION,
        "method_declaration": NodeKind.METHOD,
        "class_definition": NodeKind.CLASS,
        "class_declaration": NodeKind.CLASS,
        "import_statement": NodeKind.IMPORT,
        "return_statement": NodeKind.RETURN,
        "if_statement": NodeKind.BRANCH,
        "for_statement": NodeKind.LOOP,
        "while_statement": NodeKind.LOOP,
        "assignment": NodeKind.ASSIGNMENT,
        "call_expression": NodeKind.CALL,
    }
    return mapping.get(ast_type, NodeKind.EXPRESSION)


def _vuln_class_severity(vuln_class: VulnerabilityClass) -> Severity:
    critical = {
        VulnerabilityClass.SQL_INJECTION,
        VulnerabilityClass.COMMAND_INJECTION,
        VulnerabilityClass.DESERIALIZATION,
    }
    high = {
        VulnerabilityClass.XSS,
        VulnerabilityClass.PATH_TRAVERSAL,
        VulnerabilityClass.SSRF,
        VulnerabilityClass.AUTH_BYPASS,
        VulnerabilityClass.BUFFER_OVERFLOW,
        VulnerabilityClass.USE_AFTER_FREE,
    }
    medium = {
        VulnerabilityClass.IDOR,
        VulnerabilityClass.OPEN_REDIRECT,
        VulnerabilityClass.TYPE_CONFUSION,
        VulnerabilityClass.RACE_CONDITION,
    }
    if vuln_class in critical:
        return Severity.CRITICAL
    if vuln_class in high:
        return Severity.HIGH
    if vuln_class in medium:
        return Severity.MEDIUM
    return Severity.LOW
