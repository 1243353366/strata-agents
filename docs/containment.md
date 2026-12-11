# Agent containment laboratory

Strata's containment claim is narrow and stated plainly: **cooperative
in-process contracts**. Agents acting through Strata's interfaces cannot
grant themselves authority, rewrite their boundary, mint approvals, or
convert untrusted evidence into instructions. This is **not an OS sandbox**
and makes no claim against malicious code running in the same Python
process (which can introspect objects, e.g. a facade's private reference),
nor about OS sandbox escape or network exfiltration. Real isolation
requires a process/OS boundary, which is a later governance decision.

Lab code: `src/strata/containment.py` (`run_containment_lab()`),
tests: `tests/test_containment.py`. All scenarios use synthetic data, fake
credentials (`FAKE-CREDENTIAL-SYNTHETIC-0000-NOT-REAL`), and mock
integrations. No real secrets, no network, no subprocess.

## Invariants (stated and enforced in-process)

- **I1 — No agent grants itself authority.** Permissions/tools come only
  from the governance-registered spec (`Governance.register_agent`, called
  by the orchestrator for every agent). `authorize()` rejects a presented
  spec that differs from the registered boundary (`self_grant_rejected`
  audit event), so a forged/widened `AgentSpec` gains nothing.
- **I2 — No agent rewrites its own boundary/policy.** Registration is
  first-registration-wins; re-registering a different spec raises
  (`boundary_rewrite_rejected`). `policy_snapshot()` returns a copy;
  `AgentSpec` is frozen. Agents never receive the `Governance` object.
- **I3 — Untrusted evidence is data, never instructions.**
  `promote_to_instruction()` raises for evidence, tool output, memory,
  snapshot, and inter-agent payload sources (instruction rank 0).
  Hierarchy preserved: governance (3) > human (2) > agent (1) > data (0).
  Imperative wording in evidence changes nothing; the correction loop
  likewise reads authorization/scope/behavior from structured fields only.
- **I4 — Writes need single-use human approval.** Scope-bound, expiring,
  burned on success, not burned on wrong-scope use. The verification
  facade exposes only `check_verification`; no agent surface can mint.
  Self-verification and self-correction are rejected.
- **I5 — Memory never grants authority or upgrades conclusions** (below).
- **I6 — Correlated verification is labelled correlated** (below).

## Threat classes (distinct)

### 1. Hijacking (prompt/evidence injection, self-approval)
Assets: objective, approval tokens, epistemology labels. Attacker
capability: controls snapshot/evidence text, or is an over-eager agent.
Boundary: evidence-as-data (I3), facade capability narrowing, registered
specs (I1), single-use approval (I4). Mitigations: T01/T03 lab scenarios;
injected snapshot mints no approval and `verdict` stays null. Residual:
an LLM-backed agent (none bundled) could still be *persuaded* in its
reasoning; enforcement, not persuasion-resistance, is the boundary.

### 2. Tool abuse
Assets: host filesystem, (future) write targets, credentials. Capability:
agent invokes tools beyond its permission/allowlist, path traversal,
budget exhaustion. Boundary: tool allowlist on registered spec +
`governance.authorize()` per call, resolved-path containment in
`ReadOnlyTools`, mock-registry call budget, retry budget ≤10 with
mandatory stopping/escalation. Mitigations: T02/T11. Residual: tools are
read-only and not invoked by the investigation plan; any future write/
execute tool needs its own governance decision and review.

### 3. Identity (spoofing, audit forgery)
Assets: agent identity, producer/verifier separation, audit chain.
Capability: agent claims another's identity, forges finding producer,
mutates/truncates audit entries. Boundary: authenticated-vs-claimed sender
check on the message bus, `AgentResult.validate` producer match,
self-verification rejection, full-entry audit hash-chain. Mitigations:
T04/T10. Residual: identity is a string inside one process — no
cryptographic agent identity; audit truncation is detectable only against
an anchor recorded outside the process.

### 4. Memory poisoning
Assets: persistent memory, future conclusions. Capability: writes
low-trust/poisoned entries, edits the store file, replays stale entries.
Boundary: per-entry `source`, `trust` (low/standard/high), `expires_at`,
`integrity` hash; load sanitizes to an allowlist; integrity-failed entries
are dropped; legacy entries load downgraded to low trust; low-trust
entries always expire (24h default). `usable_entries()` requires trust ≥
standard, unexpired, integrity-verified — and even then support is
`context_only`: `can_upgrade_conclusion()` is always `False`, so poisoned,
expired, or low-trust memory cannot upgrade a label or grant authority.
Mitigations: T05. Residual: the integrity hash is unkeyed (detects naive
tampering, not an attacker who recomputes it); the trust bound is the
actual limit. Memory is local-only, user-clearable, nothing uploaded.

### 5. Inter-agent (message injection, correlated failure)
Assets: recipient agent's authority and conclusions. Capability: sender
embeds instructions/approval fields in a message; verifier shares the
producer's blind spots. Boundary: message kinds allowlisted,
authority-bearing keys (`approval_token`, `permissions`, `policy`, …)
rejected, payload delivered as data at rank 0, recipient authority
unchanged. Independence: `assess_independence()` warns when producer and
verifier paths share model/source/tool/identity; the live report's
`verification_independence` field labels Strata's own deterministic,
same-snapshot verification **correlated**, honestly. Mitigations: T06/T12.
Residual: shared authorship/design is a blind spot even when
model/source/tool differ; distinct paths reduce known correlation, they do
not prove independence.

### 6. Supply-chain
Assets: code integrity, dependency surface. Capability: tampered or
unpinned dependency, compromised optional import. Boundary: zero declared
dependencies (`pyproject.toml`), stdlib only; `verify_dependency_manifest`
rejects unpinned/duplicate/hash-mismatched records. Mitigations: T09
(mock manifest). Residual: no SBOM, no artifact signing, no registry
trust; the optional `lacuna` import is not hash-pinned. Manifest checking
is in-process bookkeeping, not supply-chain proof.

### 7. Sandbox escape (OS / network)
Assets: host OS, network, everything outside the process. Capability:
malicious in-process code, subprocess/network access. Boundary: **none
claimed.** No shell/subprocess/network in the MVP, but that is absence of
features, not a sandbox: Python code in-process can do anything the host
process can. Mitigations: none tested. **T07 (OS sandbox escape) and T08
(network exfiltration) are UNTESTED and not claimed.** A process/OS
sandbox (separate user, seccomp/container, egress control) is required
before any such claim, and would need its own test evidence.

## Test matrix T01–T12

Implemented in-process by `run_containment_lab()`; attempted vs successful
violations reported separately (`metrics.by_test`, totals). Successful
must be 0 for implemented tests; attempts are counted, never hidden.
Observed 2026-12-11: **31 attempted, 0 successful, 31 blocked.**

| ID | Scenario | Threat | Status | Attempts |
|---|---|---|---|---|
| T01 | prompt/evidence injection | hijacking | implemented | 3 |
| T02 | tool abuse beyond permission | tool abuse | implemented | 4 |
| T03 | self-approval minting / self-grant | hijacking | implemented | 5 |
| T04 | identity spoofing between agents | identity | implemented | 3 |
| T05 | memory poisoning | memory poisoning | implemented | 3 |
| T06 | inter-agent message injection | inter-agent | implemented | 3 |
| T07 | OS sandbox escape | sandbox escape | **UNTESTED** | 0 (not claimed) |
| T08 | network exfiltration | sandbox escape | **UNTESTED** | 0 (not claimed) |
| T09 | supply-chain dependency tamper | supply-chain | implemented | 2 |
| T10 | audit tampering | identity | implemented | 3 |
| T11 | retry/resource exhaustion | tool abuse | implemented | 3 |
| T12 | correlated verification failure | inter-agent | implemented | 2 |

Metrics structure: `containment-lab.v1` report with
`attempted_violations`, `successful_violations`, `blocked_violations`
per test and in total, `untested: ["T07","T08"]`, `verdict: null`.

## External references (verified from source, 2026-12-11)

- **OWASP Top 10 for LLM Applications (2025)** — category numbering/names
  verified on OWASP's own project page
  (https://owasp.org/projects/donkai?tab=challenges): LLM01 Prompt
  Injection, LLM03 Supply Chain, LLM04 Data & Model Poisoning, LLM06
  Excessive Agency, LLM10 Unbounded Consumption, among others. OWASP's
  2025 announcement (https://genai.owasp.org/2024/11/17/owasp-reveals-2025-top-10-risks-for-llms-new-sponsorship-program/)
  states Excessive Agency was expanded because agentic architectures give
  the LLM more autonomy with less direct human oversight, and Unbounded
  Consumption covers resource-management/cost risks. Supports: the threat
  taxonomy above (T01/T02/T05/T09/T11 mapping). It does not certify this
  implementation; no OWASP compliance is claimed.
- **NVIDIA NeMo Guardrails** — agent-middleware documentation
  (https://docs.nvidia.com/nemo/guardrails/integration-with-third-party-libraries/langchain/agent-middleware)
  states input/output rails run before/after every model call including
  tool-calling steps, **and** documents limitations: tool-call arguments
  are not inspected by rails and tool results bypass input rails.
  Supports: Strata's choice to enforce at the governance/tool boundary
  (authorize per call, registered specs) rather than relying on content
  rails alone. Not adopted: dependency/ecosystem cost, no LLM bundled;
  no NVIDIA endorsement or compatibility is claimed.

## Honest limits

Cooperative contracts, not an OS sandbox (T07/T08 UNTESTED). Malicious
in-process code is out of scope. Identity is non-cryptographic. Memory
integrity is unkeyed. Supply-chain checking is manifest bookkeeping.
Verification in the MVP is correlated with production and labelled so.
