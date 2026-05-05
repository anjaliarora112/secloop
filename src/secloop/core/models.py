"""Core domain models used across SecLoop subsystems."""

from __future__ import annotations

import hashlib
import time
from enum import StrEnum
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from pydantic import BaseModel, Field

if TYPE_CHECKING:
    from pathlib import Path

# ---------------------------------------------------------------------------
# Graph primitives
# ---------------------------------------------------------------------------


class NodeKind(StrEnum):
    FUNCTION = "function"
    METHOD = "method"
    CLASS = "class"
    MODULE = "module"
    PARAMETER = "parameter"
    VARIABLE = "variable"
    CALL = "call"
    RETURN = "return"
    LITERAL = "literal"
    BRANCH = "branch"
    LOOP = "loop"
    IMPORT = "import"
    ASSIGNMENT = "assignment"
    EXPRESSION = "expression"


class EdgeKind(StrEnum):
    AST_CHILD = "ast_child"
    CFG_NEXT = "cfg_next"
    CFG_TRUE = "cfg_true"
    CFG_FALSE = "cfg_false"
    DFG_DEF = "dfg_def"
    DFG_USE = "dfg_use"
    CALL_EDGE = "call_edge"
    RETURN_EDGE = "return_edge"
    TAINT_FLOW = "taint_flow"
    CONTAINS = "contains"


class GraphNode(BaseModel):
    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    kind: NodeKind
    name: str = ""
    file_path: str = ""
    start_line: int = 0
    end_line: int = 0
    language: str = ""
    properties: dict[str, Any] = Field(default_factory=dict)

    def content_hash(self) -> str:
        payload = f"{self.kind}:{self.name}:{self.file_path}:{self.start_line}"
        return hashlib.sha256(payload.encode()).hexdigest()[:16]


class GraphEdge(BaseModel):
    source: str
    target: str
    kind: EdgeKind
    properties: dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Vulnerability & Finding models
# ---------------------------------------------------------------------------


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class VulnerabilityClass(StrEnum):
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    COMMAND_INJECTION = "command_injection"
    PATH_TRAVERSAL = "path_traversal"
    SSRF = "ssrf"
    IDOR = "idor"
    AUTH_BYPASS = "auth_bypass"
    INFO_DISCLOSURE = "info_disclosure"
    BUFFER_OVERFLOW = "buffer_overflow"
    USE_AFTER_FREE = "use_after_free"
    TYPE_CONFUSION = "type_confusion"
    DESERIALIZATION = "deserialization"
    OPEN_REDIRECT = "open_redirect"
    CRYPTO_WEAKNESS = "crypto_weakness"
    RACE_CONDITION = "race_condition"
    TAINT_FLOW = "taint_flow"
    CUSTOM = "custom"


class TaintSource(BaseModel):
    node_id: str
    label: str = ""
    source_type: str = ""


class TaintSink(BaseModel):
    node_id: str
    label: str = ""
    sink_type: str = ""


class TaintFlow(BaseModel):
    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    source: TaintSource
    sink: TaintSink
    path: list[str] = Field(default_factory=list)
    sanitizers: list[str] = Field(default_factory=list)
    is_sanitized: bool = False
    vulnerability_class: VulnerabilityClass = VulnerabilityClass.TAINT_FLOW


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    vulnerability_class: VulnerabilityClass
    severity: Severity = Severity.MEDIUM
    file_path: str = ""
    start_line: int = 0
    end_line: int = 0
    message: str = ""
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    taint_flow: TaintFlow | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    timestamp: float = Field(default_factory=time.time)


class TriageDecision(StrEnum):
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    NEEDS_REVIEW = "needs_review"


class TriageRecord(BaseModel):
    finding_id: str
    decision: TriageDecision
    engineer: str = ""
    notes: str = ""
    timestamp: float = Field(default_factory=time.time)


# ---------------------------------------------------------------------------
# Coverage & Feedback signals
# ---------------------------------------------------------------------------


class CoverageData(BaseModel):
    file_path: str
    covered_lines: set[int] = Field(default_factory=set)
    total_lines: int = 0
    covered_branches: set[str] = Field(default_factory=set)
    total_branches: int = 0

    @property
    def line_rate(self) -> float:
        return len(self.covered_lines) / max(self.total_lines, 1)

    @property
    def branch_rate(self) -> float:
        return len(self.covered_branches) / max(self.total_branches, 1)


class FeedbackSignalKind(StrEnum):
    COVERAGE_INCREMENT = "coverage_increment"
    CRASH = "crash"
    SANITIZER_VIOLATION = "sanitizer_violation"
    TRIAGE = "triage"
    MUTATION_SCORE = "mutation_score"
    COMPILATION_RESULT = "compilation_result"
    ORACLE_VERDICT = "oracle_verdict"
    WARNING_HISTORY = "warning_history"


class FeedbackSignal(BaseModel):
    kind: FeedbackSignalKind
    source: str = ""
    payload: dict[str, Any] = Field(default_factory=dict)
    timestamp: float = Field(default_factory=time.time)


# ---------------------------------------------------------------------------
# Test artifacts
# ---------------------------------------------------------------------------


class GeneratedTest(BaseModel):
    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    target_function: str = ""
    file_path: str = ""
    language: str = "python"
    source_code: str = ""
    vulnerability_class: VulnerabilityClass | None = None
    structural_context: dict[str, Any] = Field(default_factory=dict)
    oracle_assertions: list[str] = Field(default_factory=list)
    generation_round: int = 0


# ---------------------------------------------------------------------------
# Analysis session
# ---------------------------------------------------------------------------


class AnalysisSession(BaseModel):
    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    project_root: str = ""
    started_at: float = Field(default_factory=time.time)
    iteration: int = 0
    findings: list[Finding] = Field(default_factory=list)
    coverage: dict[str, CoverageData] = Field(default_factory=dict)
    feedback_signals: list[FeedbackSignal] = Field(default_factory=list)
    generated_tests: list[GeneratedTest] = Field(default_factory=list)
    triage_records: list[TriageRecord] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    def total_coverage_rate(self) -> float:
        if not self.coverage:
            return 0.0
        total_covered = sum(len(c.covered_lines) for c in self.coverage.values())
        total_lines = sum(c.total_lines for c in self.coverage.values())
        return total_covered / max(total_lines, 1)

    def confirmed_findings(self) -> list[Finding]:
        confirmed_ids = {
            t.finding_id for t in self.triage_records if t.decision == TriageDecision.TRUE_POSITIVE
        }
        return [f for f in self.findings if f.id in confirmed_ids]

    def false_positive_ids(self) -> set[str]:
        return {
            t.finding_id for t in self.triage_records if t.decision == TriageDecision.FALSE_POSITIVE
        }


# ---------------------------------------------------------------------------
# Project metadata
# ---------------------------------------------------------------------------


class SourceFile(BaseModel):
    path: Path
    language: str
    content_hash: str = ""
    line_count: int = 0

    @classmethod
    def from_path(cls, path: Path, language: str) -> SourceFile:
        content = path.read_text(errors="replace")
        content_hash = hashlib.sha256(content.encode()).hexdigest()[:16]
        return cls(
            path=path,
            language=language,
            content_hash=content_hash,
            line_count=content.count("\n") + 1,
        )
