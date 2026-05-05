# SecLoop

**Unified Adaptive Security Testing Framework**

SecLoop bridges structural program analysis, feedback-driven testing, and LLM-augmented test generation into a single closed-loop system — resolving the *structural–adaptive fragmentation* identified in [Wienczkowski 2026](https://arxiv.org/abs/2604.27000).

## Problem

Modern security testing tools fall into isolated silos:

| Domain | Structural Depth | Adaptive Feedback |
|--------|:----------------:|:-----------------:|
| Static Analysis (SAST) | High | None |
| DevSecOps Pipelines | Low | Partial |
| Fuzzing / SBST | Low–Medium | High |
| LLM Test Generation | None (text) | Partial |

No existing system simultaneously achieves **high structural depth**, **adaptive feedback integration**, and **closed-loop incorporation of security engineer triage decisions**.

## Solution

SecLoop unifies all five domains into a continuously adapting feedback loop:

```
┌──────────────────────────────────────────────────────────┐
│                    SecLoop Engine                        │
│                                                          │
│  ┌─────────────┐    ┌──────────────┐    ┌────────────┐  │
│  │  Structural  │───▶│   Adaptive   │───▶│  Security  │  │
│  │  Analysis    │    │   Testing    │    │  Oracles   │  │
│  │  (CPG/Taint) │    │  (Fuzzing)   │    │            │  │
│  └──────┬───────┘    └──────┬───────┘    └─────┬──────┘  │
│         │                   │                  │         │
│         │    ┌──────────────┴────────────┐     │         │
│         │    │   Feedback Loop           │     │         │
│         │    │   (Triage + Signals)      │◀────┘         │
│         │    └──────────────┬────────────┘               │
│         │                   │                            │
│         ▼                   ▼                            │
│  ┌─────────────┐    ┌──────────────┐                    │
│  │    LLM       │    │   CI/CD      │                    │
│  │  Generation  │    │ Integration  │                    │
│  └─────────────┘    └──────────────┘                    │
└──────────────────────────────────────────────────────────┘
```

### Five Research Challenges Addressed

1. **Semantically Guided Adaptive Testing** — CPG structural artifacts guide fuzzer mutation strategies and seed selection
2. **Closed-Loop Static–Dynamic Feedback** — Runtime signals (crashes, coverage, sanitizer violations) update the structural model; updated models guide subsequent testing
3. **Security-Oriented Test Oracles** — Automated oracles for input validation, information disclosure, authorization bypass (beyond crash/coverage)
4. **Polyglot & Cross-Language Integration** — Multi-language analysis with cross-language taint flow detection
5. **Scalable CI/CD Deployment** — Incremental analysis, content-hash caching, latency budgeting, SARIF output

## Installation

```bash
pip install -e ".[dev]"
```

## Quick Start

### CLI

```bash
# Initialize SecLoop in your project
secloop init /path/to/project

# Run a full security analysis
secloop scan /path/to/project

# Incremental analysis (only changed files)
secloop scan /path/to/project --base-ref HEAD~1

# Deep analysis with closed-loop feedback
secloop scan /path/to/project --depth deep --feedback closed_loop --max-iterations 10

# CI/CD mode with gate thresholds
secloop scan . --fail-on-critical 0 --fail-on-high 0
```

### Python API

```python
from pathlib import Path
from secloop.config import SecLoopConfig, FeedbackMode
from secloop.core.engine import SecLoopEngine

config = SecLoopConfig(
    project_root=Path("."),
    languages=["python", "javascript"],
    feedback_mode=FeedbackMode.CLOSED_LOOP,
    max_iterations=5,
)

engine = SecLoopEngine(config)
session = engine.run()

for finding in session.findings:
    print(f"[{finding.severity.value}] {finding.vulnerability_class.value}")
    print(f"  {finding.file_path}:{finding.start_line}")
    print(f"  {finding.message}")

passed, msg = engine.check_gate(max_critical=0, max_high=0)
engine.close()
```

### Triage Feedback

```bash
# Record triage decisions to train the model
secloop triage <finding-id> --decision true_positive --engineer "Alice"
secloop triage <finding-id> --decision false_positive --notes "Not exploitable in this context"
```

### CI/CD Integration (GitHub Actions)

```yaml
- name: SecLoop Security Scan
  run: |
    pip install secloop
    secloop scan . --fail-on-critical 0 --fail-on-high 3 --output .secloop

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: .secloop/reports/secloop-results.sarif
```

## Architecture

See [docs/architecture.md](docs/architecture.md) for detailed component descriptions.

### Key Components

| Component | Module | Description |
|-----------|--------|-------------|
| **CPG Builder** | `secloop.structural.cpg` | Unified Code Property Graph (AST + CFG + DFG + Taint) |
| **Taint Analyser** | `secloop.structural.taint` | Multi-language taint source/sink/sanitizer tracking |
| **Vulnerability Queries** | `secloop.structural.query` | Declarative pattern-based vulnerability detection |
| **Structural Fuzzer** | `secloop.adaptive.fuzzer` | CPG-guided mutation strategies and seed selection |
| **Mutation Engine** | `secloop.adaptive.mutation` | Security-specific payload dictionaries + structural mutations |
| **Adaptive Scheduler** | `secloop.adaptive.scheduler` | Risk-based test prioritization with coverage awareness |
| **LLM Generator** | `secloop.llm.generator` | Structurally grounded test generation via LLM |
| **Security Oracles** | `secloop.oracles.security` | Input validation, info disclosure, auth bypass oracles |
| **Feedback Loop** | `secloop.feedback.loop` | Closed-loop static–dynamic coupling controller |
| **Triage Engine** | `secloop.feedback.triage` | Human triage signal integration + pattern weight learning |
| **Model Updater** | `secloop.feedback.model_updater` | Runtime signal → structural model update policies |
| **Language Registry** | `secloop.polyglot.registry` | 12+ language detection and classification |
| **Cross-Language Bridge** | `secloop.polyglot.bridge` | Inter-language boundary and taint flow detection |
| **Incremental Analyser** | `secloop.cicd.incremental` | Git-based change detection + transitive dependency analysis |
| **Analysis Cache** | `secloop.cicd.cache` | Content-hash keyed result caching (xxhash) |
| **SARIF Reporter** | `secloop.cicd.reporter` | SARIF v2.1.0, Markdown, and JSON report generation |
| **Persistence** | `secloop.storage.db` | SQLAlchemy-based finding/session/triage storage |

## Supported Languages

Python, JavaScript/TypeScript, Java, Go, C/C++, Rust, Ruby, PHP, C#, Kotlin, Swift

## Detected Vulnerability Classes

SQL Injection, XSS, Command Injection, Path Traversal, SSRF, IDOR, Auth Bypass, Information Disclosure, Buffer Overflow, Use-After-Free, Type Confusion, Deserialization, Open Redirect, Crypto Weakness, Race Condition

## Development

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run tests
pytest tests/ -v

# Lint
ruff check src/ tests/

# Type check
mypy src/secloop/

# Format
ruff format src/ tests/
```

## License

MIT
