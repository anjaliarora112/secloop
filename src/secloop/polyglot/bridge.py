"""Cross-language taint bridge analysis (Challenge 4).

Tracks data flows across language boundaries in polyglot applications.
For example: Python API handler → Java business logic → C++ crypto library.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from secloop.core.models import (
    EdgeKind,
    GraphEdge,
    TaintFlow,
)

if TYPE_CHECKING:
    from secloop.structural.cpg import CodePropertyGraph

logger = logging.getLogger(__name__)


@dataclass
class CrossLanguageBoundary:
    """A detected boundary between two language components."""

    source_language: str
    target_language: str
    source_file: str
    target_file: str
    boundary_type: str  # e.g. "http_api", "grpc", "ffi", "file_io", "message_queue"
    source_node_id: str = ""
    target_node_id: str = ""
    data_flow_description: str = ""


# Patterns that indicate cross-language communication
BOUNDARY_PATTERNS: dict[str, list[tuple[str, str]]] = {
    "python": [
        (r"requests\.(get|post|put|delete|patch)\(", "http_client"),
        (r"httpx\.(get|post|put|delete|patch)\(", "http_client"),
        (r"grpc\.", "grpc_client"),
        (r"ctypes\.", "ffi_call"),
        (r"subprocess\.(run|call|Popen)\(", "process_invoke"),
        (r"pika\.|kafka\.|celery\.", "message_queue"),
    ],
    "javascript": [
        (r"fetch\(|axios\.", "http_client"),
        (r"require\(['\"].*\.node['\"]\)", "native_addon"),
        (r"grpc\.", "grpc_client"),
        (r"child_process\.", "process_invoke"),
        (r"amqplib|kafkajs", "message_queue"),
    ],
    "java": [
        (r"HttpClient|RestTemplate|WebClient", "http_client"),
        (r"ManagedChannel|stub\.", "grpc_client"),
        (r"JNI|native\s+\w+", "jni_call"),
        (r"ProcessBuilder|Runtime\.exec", "process_invoke"),
        (r"RabbitTemplate|KafkaTemplate", "message_queue"),
    ],
    "go": [
        (r"http\.(Get|Post|NewRequest)", "http_client"),
        (r"grpc\.Dial", "grpc_client"),
        (r"#cgo|C\.", "cgo_call"),
        (r"exec\.Command", "process_invoke"),
        (r"amqp\.|kafka\.", "message_queue"),
    ],
}

# Patterns for API endpoint definitions (targets of cross-language calls)
ENDPOINT_PATTERNS: dict[str, list[tuple[str, str]]] = {
    "python": [
        (r"@app\.route\(['\"]([^'\"]+)", "http_endpoint"),
        (r"@router\.(get|post|put|delete)\(['\"]([^'\"]+)", "http_endpoint"),
        (r"class\s+\w+Servicer", "grpc_endpoint"),
    ],
    "javascript": [
        (r"app\.(get|post|put|delete)\(['\"]([^'\"]+)", "http_endpoint"),
        (r"router\.(get|post|put|delete)\(['\"]([^'\"]+)", "http_endpoint"),
    ],
    "java": [
        (r"@(Get|Post|Put|Delete)Mapping\(['\"]([^'\"]+)", "http_endpoint"),
        (r"@RequestMapping\(['\"]([^'\"]+)", "http_endpoint"),
        (r"@GrpcService", "grpc_endpoint"),
    ],
    "go": [
        (r"HandleFunc\(['\"]([^'\"]+)", "http_endpoint"),
        (r"Handle\(['\"]([^'\"]+)", "http_endpoint"),
        (r"RegisterServiceServer", "grpc_endpoint"),
    ],
}


class CrossLanguageBridge:
    """Analyses cross-language data flows in polyglot applications."""

    def __init__(self) -> None:
        self._boundaries: list[CrossLanguageBoundary] = []

    @property
    def boundaries(self) -> list[CrossLanguageBoundary]:
        return list(self._boundaries)

    def detect_boundaries(self, cpg: CodePropertyGraph) -> list[CrossLanguageBoundary]:
        """Detect cross-language communication boundaries in the CPG."""
        boundaries: list[CrossLanguageBoundary] = []

        clients: list[
            tuple[str, str, str, str]
        ] = []  # (node_id, file_path, language, boundary_type)
        endpoints: list[
            tuple[str, str, str, str]
        ] = []  # (node_id, file_path, language, endpoint_type)

        for nid, attrs in cpg.graph.nodes(data=True):
            data = attrs.get("data")
            if data is None or not hasattr(data, "language") or not hasattr(data, "name"):
                continue

            language = data.language
            name = data.name

            for pattern_str, boundary_type in BOUNDARY_PATTERNS.get(language, []):
                if re.search(pattern_str, name):
                    clients.append((nid, data.file_path, language, boundary_type))

            for pattern_str, endpoint_type in ENDPOINT_PATTERNS.get(language, []):
                if re.search(pattern_str, name):
                    endpoints.append((nid, data.file_path, language, endpoint_type))

        for client_nid, client_file, client_lang, client_type in clients:
            for ep_nid, ep_file, ep_lang, ep_type in endpoints:
                if client_lang != ep_lang and self._types_compatible(client_type, ep_type):
                    boundary = CrossLanguageBoundary(
                        source_language=client_lang,
                        target_language=ep_lang,
                        source_file=client_file,
                        target_file=ep_file,
                        boundary_type=client_type,
                        source_node_id=client_nid,
                        target_node_id=ep_nid,
                        data_flow_description=(
                            f"{client_lang} {client_type} call → {ep_lang} {ep_type}"
                        ),
                    )
                    boundaries.append(boundary)

                    cpg.graph.add_edge(
                        client_nid,
                        ep_nid,
                        data=GraphEdge(
                            source=client_nid,
                            target=ep_nid,
                            kind=EdgeKind.CALL_EDGE,
                            properties={
                                "cross_language": True,
                                "source_language": client_lang,
                                "target_language": ep_lang,
                                "boundary_type": client_type,
                            },
                        ),
                    )

        self._boundaries.extend(boundaries)
        return boundaries

    def find_cross_language_taint_flows(self, cpg: CodePropertyGraph) -> list[TaintFlow]:
        """Identify taint flows that cross language boundaries."""
        cross_flows: list[TaintFlow] = []

        for flow in cpg.taint_flows:
            languages_in_path: set[str] = set()
            for node_id in flow.path:
                node_data = cpg.graph.nodes.get(node_id, {}).get("data")
                if node_data and hasattr(node_data, "language"):
                    languages_in_path.add(node_data.language)

            if len(languages_in_path) > 1:
                cross_flows.append(flow)

        return cross_flows

    def _types_compatible(self, client_type: str, endpoint_type: str) -> bool:
        compatible_pairs = {
            ("http_client", "http_endpoint"),
            ("grpc_client", "grpc_endpoint"),
        }
        return (client_type, endpoint_type) in compatible_pairs


def detect_project_boundaries(cpg: CodePropertyGraph) -> list[CrossLanguageBoundary]:
    """Convenience function for boundary detection."""
    bridge = CrossLanguageBridge()
    return bridge.detect_boundaries(cpg)
