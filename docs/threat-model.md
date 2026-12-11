# Threat model

Containment laboratory, invariants I1–I6, distinct threat classes, and the
T01–T12 test matrix (T07/T08 UNTESTED): [containment.md](containment.md).

Assets: snapshot evidence, memory store, audit chain, host filesystem.
Adversaries: malicious/malformed snapshot, prompt-injected descriptions,
a compromised or over-eager agent, accidental self-approval.

- Snapshot is untrusted input: 10 MiB cap checked by stat before reading
  and enforced while streaming, repo cap 1000, private records excluded
  (truthy/visibility shapes), values cleaned to bounded depth/size, deep
  nesting rejected cleanly, non-string topics ignored, evidence IDs made
  unique, strict JSON output. Description text is data, never
  instructions: no agent executes snapshot content.
- Path traversal denied in read-only tools (resolved-path containment);
  reads stream at most 1 MiB, directory listing is islice-bounded, wrong
  types/non-directories are clean ContractErrors. Execution tools are not
  invoked by the investigation plan (no filesystem scope supplied).
- Capability narrowing: verification gets a facade with only
  check_verification; agents get snapshot/finding/evidence copies. This is
  a cooperative contract, not a sandbox against malicious in-process code.
- No network, no shell, no subprocess, no dynamic code execution in MVP.
- Writes: denied by default; approval token single-use/scope-bound/
  expiring; wrong-scope use does not burn it; CLI cannot mint approvals
  and agents never receive the Governance object.
- Self-verification rejected in governance, per finding.
- Audit chain: full entry hashed, extra/missing fields detected, NaN or
  non-dict detail rejected cleanly. Truncation detectable only against an
  anchor recorded outside the process and compared later; the report
  carries head+entries for that purpose, self-comparison proves nothing.
- Memory: local only, size/entry caps, atomic writes, load sanitized to
  allowlist shape, corrupt store flagged in report and preserved by rename
  before overwrite. Poisoning bound: summaries truncated, kinds allowlisted.
- Retry budget bounded (<=10); governance failures not retryable;
  verification failure retries then escalates; escalation to human is a
  terminal state, not a loop. Agent timeout is post-hoc/cooperative and
  does not preempt a hung agent.

Out of scope MVP: LLM prompt injection against a model (no model),
multi-process state, write execution, authentication of the human
approver (token issuance is the trust boundary).
