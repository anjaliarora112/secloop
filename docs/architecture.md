# SecLoop Architecture

## Overview

SecLoop implements a unified adaptive security testing framework that resolves the structural–adaptive fragmentation identified by Wienczkowski (2026). The architecture integrates five subsystems into a continuously adapting feedback loop.

## System Architecture

```
                    ┌─────────────────────────────┐
                    │        CLI / API             │
                    │      (secloop.cli)           │
                    └─────────────┬───────────────┘
                                  │
                    ┌─────────────▼───────────────┐
                    │     SecLoopEngine            │
                    │   (secloop.core.engine)      │
                    │                              │
                    │  Orchestrates the adaptive   │
                    │  security testing loop       │
                    └──┬──────┬──────┬──────┬──┬──┘
                       │      │      │      │  │
          ┌────────────┘  ┌───┘  ┌───┘  ┌───┘  └────────────┐
          ▼               ▼      ▼      ▼                    ▼
┌─────────────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌─────────┐
│   Structural    │ │ Adaptive │ │   LLM    │ │ Security │ │  CI/CD  │
│   Analysis      │ │ Testing  │ │Generator │ │ Oracles  │ │  Integ. │
│                 │ │          │ │          │ │          │ │         │
│ • CPG Builder   │ │ • Fuzzer │ │ • Prompt │ │ • Input  │ │ • Incr. │
│ • AST Parser    │ │ • Mutate │ │ • Gen    │ │ • Info   │ │ • Cache │
│ • CFG Builder   │ │ • Cover  │ │ • Oracle │ │ • Auth   │ │ • SARIF │
│ • DFG Builder   │ │ • Sched  │ │   Synth  │ │          │ │ • Gate  │
│ • Taint         │ │          │ │          │ │          │ │         │
│ • Query Engine  │ │          │ │          │ │          │ │         │
└────────┬────────┘ └─────┬────┘ └────┬─────┘ └────┬─────┘ └────┬────┘
         │                │           │             │            │
         └────────┬───────┴───────────┴─────────────┘            │
                  │                                              │
         ┌────────▼────────────────────────────┐                 │
         │        Feedback Loop                │                 │
         │   (secloop.feedback)                │                 │
         │                                     │                 │
         │  • FeedbackLoopController           │                 │
         │  • SignalProcessor                  │                 │
         │  • TriageFeedbackEngine             │                 │
         │  • StructuralModelUpdater           │                 │
         └────────┬────────────────────────────┘                 │
                  │                                              │
         ┌────────▼────────────────────────────┐                 │
         │        Polyglot Support             │                 │
         │   (secloop.polyglot)                │                 │
         │                                     │                 │
         │  • LanguageRegistry (12+ langs)     │                 │
         │  • CrossLanguageBridge              │                 │
         └────────┬────────────────────────────┘                 │
                  │                                              │
         ┌────────▼────────────────────────────────────────┬─────┘
         │                  Storage                        │
         │            (secloop.storage.db)                  │
         │                                                 │
         │  Findings, Sessions, Triage Records,            │
         │  Pattern Weights (SQLAlchemy / SQLite)           │
         └─────────────────────────────────────────────────┘
```

## Feedback Loop Cycle

The core innovation is the closed feedback loop:

1. **Structural Analysis** → CPG construction, taint analysis, vulnerability querying
2. **Adaptive Testing** → Structurally-guided fuzzing, mutation-based input generation
3. **Oracle Verification** → Security property assertion (not just crash/coverage)
4. **Signal Collection** → Coverage, crashes, sanitizer violations, oracle verdicts
5. **Model Update** → Feedback signals update CPG annotations, pattern weights, priorities
6. **Triage Integration** → Human decisions (TP/FP) train the pattern weight model
7. **Loop** → Updated model guides next iteration of analysis and testing

## Key Design Decisions

### Persistent Structural Model
The CPG is a persistent, updateable model that evolves as testing evidence accumulates. This is the "persistent structural model" architecture described in Challenge 2.

### Triage-as-Feedback
Security engineer triage decisions are treated as first-class feedback signals. False positive dismissals decay pattern weights; true positive confirmations boost them.

### Latency-Aware Orchestration
The engine respects CI/CD latency budgets. Analysis stages check remaining time budget before proceeding. Incremental analysis and content-hash caching minimize redundant work.

### Template-Based LLM Fallback
When no LLM API key is configured, the generator falls back to template-based test generation using structural context from the CPG.
