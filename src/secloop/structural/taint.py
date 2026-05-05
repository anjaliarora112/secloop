"""Taint analysis engine tracking attacker-controlled data through the program."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

import networkx as nx  # type: ignore[import-untyped]

from secloop.core.models import (
    TaintFlow,
    TaintSink,
    TaintSource,
    VulnerabilityClass,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Taint specification
# ---------------------------------------------------------------------------


@dataclass
class TaintSpec:
    """Language-specific taint source / sink / sanitizer definitions."""

    sources: dict[str, str] = field(default_factory=dict)
    sinks: dict[str, tuple[str, VulnerabilityClass]] = field(default_factory=dict)
    sanitizers: dict[str, str] = field(default_factory=dict)


# Pre-built specs per language
PYTHON_TAINT_SPEC = TaintSpec(
    sources={
        "request.args": "http_param",
        "request.form": "http_param",
        "request.json": "http_body",
        "request.data": "http_body",
        "request.headers": "http_header",
        "request.cookies": "http_cookie",
        "input(": "stdin",
        "sys.argv": "cli_arg",
        "os.environ": "env_var",
        "request.GET": "http_param",
        "request.POST": "http_param",
        "request.query_params": "http_param",
    },
    sinks={
        "cursor.execute(": ("sql_exec", VulnerabilityClass.SQL_INJECTION),
        "execute(": ("sql_exec", VulnerabilityClass.SQL_INJECTION),
        "subprocess.call(": ("cmd_exec", VulnerabilityClass.COMMAND_INJECTION),
        "subprocess.run(": ("cmd_exec", VulnerabilityClass.COMMAND_INJECTION),
        "subprocess.Popen(": ("cmd_exec", VulnerabilityClass.COMMAND_INJECTION),
        "os.system(": ("cmd_exec", VulnerabilityClass.COMMAND_INJECTION),
        "os.popen(": ("cmd_exec", VulnerabilityClass.COMMAND_INJECTION),
        "eval(": ("code_exec", VulnerabilityClass.COMMAND_INJECTION),
        "exec(": ("code_exec", VulnerabilityClass.COMMAND_INJECTION),
        "open(": ("file_open", VulnerabilityClass.PATH_TRAVERSAL),
        "render_template_string(": ("template_render", VulnerabilityClass.XSS),
        "Markup(": ("html_render", VulnerabilityClass.XSS),
        "redirect(": ("redirect", VulnerabilityClass.OPEN_REDIRECT),
        "pickle.loads(": ("deserialize", VulnerabilityClass.DESERIALIZATION),
        "yaml.load(": ("deserialize", VulnerabilityClass.DESERIALIZATION),
        "httpx.get(": ("http_request", VulnerabilityClass.SSRF),
        "requests.get(": ("http_request", VulnerabilityClass.SSRF),
        "urllib.request.urlopen(": ("http_request", VulnerabilityClass.SSRF),
    },
    sanitizers={
        "escape(": "html_escape",
        "quote(": "url_encode",
        "bleach.clean(": "html_sanitize",
        "markupsafe.escape(": "html_escape",
        "shlex.quote(": "shell_escape",
        "parameterize": "sql_parameterize",
        "sanitize": "generic_sanitize",
    },
)

JS_TAINT_SPEC = TaintSpec(
    sources={
        "req.query": "http_param",
        "req.body": "http_body",
        "req.params": "http_param",
        "req.headers": "http_header",
        "req.cookies": "http_cookie",
        "process.argv": "cli_arg",
        "process.env": "env_var",
        "document.location": "dom_input",
        "window.location": "dom_input",
    },
    sinks={
        "eval(": ("code_exec", VulnerabilityClass.COMMAND_INJECTION),
        "exec(": ("cmd_exec", VulnerabilityClass.COMMAND_INJECTION),
        "child_process.exec(": ("cmd_exec", VulnerabilityClass.COMMAND_INJECTION),
        "innerHTML": ("dom_write", VulnerabilityClass.XSS),
        "document.write(": ("dom_write", VulnerabilityClass.XSS),
        ".query(": ("sql_exec", VulnerabilityClass.SQL_INJECTION),
        "res.redirect(": ("redirect", VulnerabilityClass.OPEN_REDIRECT),
        "fetch(": ("http_request", VulnerabilityClass.SSRF),
        "axios.get(": ("http_request", VulnerabilityClass.SSRF),
    },
    sanitizers={
        "escapeHtml(": "html_escape",
        "encodeURIComponent(": "url_encode",
        "DOMPurify.sanitize(": "html_sanitize",
        "validator.escape(": "html_escape",
    },
)

JAVA_TAINT_SPEC = TaintSpec(
    sources={
        "getParameter(": "http_param",
        "getHeader(": "http_header",
        "getInputStream(": "http_body",
        "getCookies(": "http_cookie",
        "getQueryString(": "http_param",
    },
    sinks={
        "executeQuery(": ("sql_exec", VulnerabilityClass.SQL_INJECTION),
        "executeUpdate(": ("sql_exec", VulnerabilityClass.SQL_INJECTION),
        "Runtime.exec(": ("cmd_exec", VulnerabilityClass.COMMAND_INJECTION),
        "ProcessBuilder(": ("cmd_exec", VulnerabilityClass.COMMAND_INJECTION),
        "sendRedirect(": ("redirect", VulnerabilityClass.OPEN_REDIRECT),
        "ObjectInputStream(": ("deserialize", VulnerabilityClass.DESERIALIZATION),
        "new URL(": ("http_request", VulnerabilityClass.SSRF),
    },
    sanitizers={
        "StringEscapeUtils.escapeHtml": "html_escape",
        "PreparedStatement": "sql_parameterize",
        "ESAPI.encoder()": "generic_sanitize",
    },
)

LANGUAGE_TAINT_SPECS: dict[str, TaintSpec] = {
    "python": PYTHON_TAINT_SPEC,
    "javascript": JS_TAINT_SPEC,
    "java": JAVA_TAINT_SPEC,
}


# ---------------------------------------------------------------------------
# Taint analyser
# ---------------------------------------------------------------------------


class TaintAnalyser:
    """Intra-procedural taint analysis over a data-flow graph."""

    def __init__(self, spec: TaintSpec | None = None, language: str = "python") -> None:
        self.spec = spec or LANGUAGE_TAINT_SPECS.get(language, PYTHON_TAINT_SPEC)

    def analyse(self, dfg: nx.DiGraph) -> list[TaintFlow]:
        """Run taint propagation over the DFG and return discovered flows."""
        source_nodes = self._find_sources(dfg)
        sink_nodes = self._find_sinks(dfg)
        sanitizer_nodes = self._find_sanitizers(dfg)

        flows: list[TaintFlow] = []
        for src_id, src_label, src_type in source_nodes:
            for sink_id, sink_label, sink_type, vuln_class in sink_nodes:
                try:
                    paths = list(nx.all_simple_paths(dfg, src_id, sink_id, cutoff=20))
                except nx.NetworkXError:
                    continue
                for path in paths:
                    path_sanitizers = [
                        san_label for san_id, san_label in sanitizer_nodes if san_id in path
                    ]
                    flows.append(
                        TaintFlow(
                            source=TaintSource(
                                node_id=src_id, label=src_label, source_type=src_type
                            ),
                            sink=TaintSink(node_id=sink_id, label=sink_label, sink_type=sink_type),
                            path=[str(p) for p in path],
                            sanitizers=path_sanitizers,
                            is_sanitized=len(path_sanitizers) > 0,
                            vulnerability_class=vuln_class,
                        )
                    )
        return flows

    def _find_sources(self, dfg: nx.DiGraph) -> list[tuple[str, str, str]]:
        results: list[tuple[str, str, str]] = []
        for node_id, attrs in dfg.nodes(data=True):
            data = attrs.get("data")
            if data is None:
                continue
            name = data.name if hasattr(data, "name") else ""
            for pattern, source_type in self.spec.sources.items():
                if pattern in name:
                    results.append((node_id, pattern, source_type))
        return results

    def _find_sinks(self, dfg: nx.DiGraph) -> list[tuple[str, str, str, VulnerabilityClass]]:
        results: list[tuple[str, str, str, VulnerabilityClass]] = []
        for node_id, attrs in dfg.nodes(data=True):
            data = attrs.get("data")
            if data is None:
                continue
            name = data.name if hasattr(data, "name") else ""
            for pattern, (sink_type, vuln_class) in self.spec.sinks.items():
                if pattern in name:
                    results.append((node_id, pattern, sink_type, vuln_class))
        return results

    def _find_sanitizers(self, dfg: nx.DiGraph) -> list[tuple[str, str]]:
        results: list[tuple[str, str]] = []
        for node_id, attrs in dfg.nodes(data=True):
            data = attrs.get("data")
            if data is None:
                continue
            name = data.name if hasattr(data, "name") else ""
            for pattern, san_label in self.spec.sanitizers.items():
                if pattern in name:
                    results.append((node_id, san_label))
        return results
