# Strata Agents

Layered agentic framework foundation, with a forensic investigation app as
its first application. Stdlib-only Python, zero dependencies.

**What:** seven independently testable layers — governance, evaluation,
execution, planning/orchestration, intelligence, knowledge, ingestion —
with specialized agents (orchestrator, research, analysis, execution,
critic, verification) under strict contracts.

**Why:** one giant LLM with tools attached can analyze, approve, and verify
its own work. Strata narrows capabilities so cooperative agents cannot:
verification receives a facade exposing only `check_verification` (it cannot
mint approvals or authorize), governance rejects self-verification, planning
cannot bypass permissions, each agent gets a snapshot copy, and writes are
denied by default behind single-use human approval tokens. These are
cooperative in-process contracts, not a sandbox against malicious code
running in the same process.

**How it helps:** ask a question about a repository snapshot; research
retrieves evidence, analysis forms labelled findings, critic seeks
counterevidence, verification re-checks citations and labels. Report is
cited, epistemology-labelled, `verdict: null`, and modifies nothing.

## Quickstart
```bash
PYTHONPATH=src python3 -m strata demo
PYTHONPATH=src python3 -m strata investigate --snapshot snapshot.json --question "evidence patterns?"
PYTHONPATH=src python3 -m strata investigate --snapshot snapshot.json --question "..." --json --memory ~/.strata-memory.json
PYTHONPATH=src python3 -m strata clear-memory --memory ~/.strata-memory.json
PYTHONPATH=src python3 -m unittest discover -s tests
```

## Layers
| # | Layer | Module | Interface |
|---|-------|--------|-----------|
| 7 | Governance | `governance.py` | permissions, policy, audit hash-chain, approval |
| 6 | Evaluation | `agents.verification_agent` | citation/label gate, verifier != producer |
| 5 | Execution | `execution.py` | read-only bounded tools, traversal denied |
| 4 | Planning/orchestration | `orchestrator.py` | plan, delegation, retry budget, stopping |
| 3 | Intelligence | `agents.py` | research/analysis/critic, model-routing seam |
| 2 | Knowledge/memory | `knowledge.py`, `memory.py` | retrieval, evidence != interpretations |
| 1 | Ingestion | `knowledge.Snapshot` | offline snapshot JSON, private excluded |

Control loop: objective → context → plan → select agent → execute
authorized → evidence → verification gate → retry budget → escalate/final.
Stopping conditions are mandatory; governance failures are not retryable.

## Guardrails / honest limits
- MVP agents are deterministic, not LLM-backed. Model routing is an
  interface seam; no provider is bundled, no API keys, no network.
- Execution tools are read-only and unit-tested, but the investigation plan
  does not invoke them (it is supplied no filesystem scope). No shell, no
  test-runner subprocess: arbitrary code execution is a later governance
  decision, not an MVP default.
- Agent timeout is post-hoc and cooperative: elapsed time is checked after
  an agent returns; it does not preempt a hung agent.
- Verification failure retries within the budget, then escalates to a
  human; it is never returned as a final verified report.
- `snapshot:inventory` citations resolve only against the real inventory
  evidence record research emits. Citation resolution is not semantic proof.
- Audit anchor (head+entries) must be recorded outside the process and
  compared later; comparing the chain to itself cannot detect truncation.
- Knowledge is retrieval over supplied snapshots, not a trained model.
  Optional `lacuna` import if present; no hard dependency.
- Findings carry epistemology labels and competing explanations,
  ordinary first. No diagnosis, trait, credibility, or authorship verdicts.
- Memory is a local JSON store the user controls; clear command included.
  Load sanitizes to an allowlist shape; a corrupt store is flagged in the
  report and preserved (renamed) before any overwrite. Nothing is uploaded.
- Audit hash-chain proves handling/order, not truth. A hash of a lie is a
  well-preserved lie.

Docs: [architecture](docs/architecture.md) · [research](docs/research.md) ·
[validation](docs/validation.md) · [threat model](docs/threat-model.md)
