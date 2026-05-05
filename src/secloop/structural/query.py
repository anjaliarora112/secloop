"""Graph-based vulnerability querying over CPGs."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

import networkx as nx  # type: ignore[import-untyped]

from secloop.core.models import Finding, NodeKind, Severity, VulnerabilityClass

if TYPE_CHECKING:
    from secloop.structural.cpg import CodePropertyGraph


@dataclass
class QueryPattern:
    """Declarative vulnerability query pattern."""

    name: str
    vulnerability_class: VulnerabilityClass
    severity: Severity = Severity.MEDIUM
    source_pattern: str = ""
    sink_pattern: str = ""
    node_kind: NodeKind | None = None
    code_pattern: str = ""
    max_path_length: int = 15
    description: str = ""


# Pre-built query library
BUILTIN_QUERIES: list[QueryPattern] = [
    QueryPattern(
        name="hardcoded_secret",
        vulnerability_class=VulnerabilityClass.CRYPTO_WEAKNESS,
        severity=Severity.HIGH,
        code_pattern=r"""(?i)(password|secret|api_key|token|private_key)\s*=\s*['\"][^'"]{8,}['\"]""",
        description="Hardcoded credential or secret in source code",
    ),
    QueryPattern(
        name="dangerous_eval",
        vulnerability_class=VulnerabilityClass.COMMAND_INJECTION,
        severity=Severity.CRITICAL,
        sink_pattern=r"\beval\s*\(",
        description="Use of eval() with potentially attacker-controlled input",
    ),
    QueryPattern(
        name="unsafe_deserialization",
        vulnerability_class=VulnerabilityClass.DESERIALIZATION,
        severity=Severity.CRITICAL,
        sink_pattern=r"pickle\.loads?\(|yaml\.(?:unsafe_)?load\(",
        description="Unsafe deserialization of potentially untrusted data",
    ),
    QueryPattern(
        name="missing_auth_check",
        vulnerability_class=VulnerabilityClass.AUTH_BYPASS,
        severity=Severity.HIGH,
        code_pattern=r"@app\.route\(.*\)\s*\ndef\s+\w+",
        description="Route handler potentially missing authentication decorator",
    ),
    QueryPattern(
        name="sql_string_format",
        vulnerability_class=VulnerabilityClass.SQL_INJECTION,
        severity=Severity.CRITICAL,
        code_pattern=r"""(?:f['\"]|\.format\().*(?:SELECT|INSERT|UPDATE|DELETE|DROP)""",
        description="SQL query constructed via string formatting",
    ),
    QueryPattern(
        name="weak_crypto",
        vulnerability_class=VulnerabilityClass.CRYPTO_WEAKNESS,
        severity=Severity.MEDIUM,
        code_pattern=r"(?:md5|sha1|DES|RC4)\s*\(",
        description="Use of weak or deprecated cryptographic algorithm",
    ),
    QueryPattern(
        name="open_redirect",
        vulnerability_class=VulnerabilityClass.OPEN_REDIRECT,
        severity=Severity.MEDIUM,
        code_pattern=r"redirect\(\s*(?:request\.|req\.)",
        description="Redirect using user-controlled URL",
    ),
    QueryPattern(
        name="path_traversal",
        vulnerability_class=VulnerabilityClass.PATH_TRAVERSAL,
        severity=Severity.HIGH,
        code_pattern=r"open\(\s*(?:os\.path\.join|request\.|req\.)",
        description="File operation using user-controlled path component",
    ),
]


class VulnerabilityQueryEngine:
    """Runs declarative vulnerability queries against a CPG."""

    def __init__(self, cpg: CodePropertyGraph) -> None:
        self.cpg = cpg

    def run_query(self, pattern: QueryPattern) -> list[Finding]:
        findings: list[Finding] = []

        if pattern.code_pattern:
            findings.extend(self._pattern_match(pattern))

        if pattern.sink_pattern:
            findings.extend(self._sink_reachability(pattern))

        return findings

    def run_all_builtin(self) -> list[Finding]:
        all_findings: list[Finding] = []
        for query in BUILTIN_QUERIES:
            all_findings.extend(self.run_query(query))
        return all_findings

    def _pattern_match(self, pattern: QueryPattern) -> list[Finding]:
        findings: list[Finding] = []
        compiled = re.compile(pattern.code_pattern)
        for _, attrs in self.cpg.graph.nodes(data=True):
            data = attrs.get("data")
            if data is None or not hasattr(data, "name"):
                continue
            if compiled.search(data.name):
                findings.append(
                    Finding(
                        vulnerability_class=pattern.vulnerability_class,
                        severity=pattern.severity,
                        file_path=data.file_path if hasattr(data, "file_path") else "",
                        start_line=data.start_line if hasattr(data, "start_line") else 0,
                        message=f"[{pattern.name}] {pattern.description}",
                        confidence=0.6,
                        evidence={"query": pattern.name, "matched_text": data.name[:100]},
                    )
                )
        return findings

    def _sink_reachability(self, pattern: QueryPattern) -> list[Finding]:
        findings: list[Finding] = []
        compiled = re.compile(pattern.sink_pattern)
        for nid, attrs in self.cpg.graph.nodes(data=True):
            data = attrs.get("data")
            if data is None or not hasattr(data, "name"):
                continue
            if compiled.search(data.name):
                predecessors = list(nx.ancestors(self.cpg.graph, nid))
                if len(predecessors) > 0:
                    findings.append(
                        Finding(
                            vulnerability_class=pattern.vulnerability_class,
                            severity=pattern.severity,
                            file_path=data.file_path if hasattr(data, "file_path") else "",
                            start_line=data.start_line if hasattr(data, "start_line") else 0,
                            message=f"[{pattern.name}] {pattern.description}",
                            confidence=0.5,
                            evidence={
                                "query": pattern.name,
                                "reachable_from_count": len(predecessors),
                            },
                        )
                    )
        return findings
