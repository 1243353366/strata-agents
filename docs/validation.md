# Validation matrix

Per 125-method taxonomy; applicability by repo type, honest statuses.
PASS / FAIL / PARTIAL / UNTESTED / BLOCKED / INCONCLUSIVE / NOT APPLICABLE.
A PASS means the named check was run and passed; design intent is PARTIAL.

| Method | Status | Evidence |
|---|---|---|
| Syntax/import/build | PASS | py_compile run; zero dependencies in pyproject |
| Unit/integration/e2e | PASS | 29 tests incl. CLI investigate + demo |
| Input/output/schema | PARTIAL | contract validation, strict JSON, deep-nesting/topic/duplicate-ID regressions; no fuzz harness |
| Error handling/negative/boundary | PARTIAL | adversarial snapshot, caps-before-read, bad CLI exit 2; not exhaustive |
| Regression | PARTIAL | suite is the baseline; review-defect regressions added, no prior release |
| State-transition | PASS | retry budget, verification-failure retry/escalation, approval single-use + wrong-scope non-burn |
| Authorization | PARTIAL | write denied, scope-bound token, verification facade cannot mint; cooperative in-process contract, not a sandbox |
| Authentication | NOT APPLICABLE | no accounts; token issuance is trust boundary |
| Data integrity/tamper | PARTIAL | audit full-entry hash, extra-field + NaN-detail regressions; truncation needs external anchor |
| Provenance/chain of custody | PARTIAL | snapshot sha256, real inventory evidence, audit anchor in report; anchor must be compared externally |
| Evidence completeness | PARTIAL | coverage cap finding; completeness vs world unknown |
| Alternative hypothesis | PASS | competing explanations ordinary-first, falsifiers |
| Analyst bias | PARTIAL | critic agent + labels; deterministic agents share author bias |
| Grounding/hallucination | PARTIAL | citations resolve only to emitted evidence (fabricated-inventory regression); resolution is not semantic proof |
| Prompt injection | PARTIAL | snapshot text never executed; no LLM to inject |
| Calibration | INCONCLUSIVE | qualitative labels, no measured probabilities claimed |
| Fuzz/property | PARTIAL | adversarial cases in suite; no fuzz harness |
| Memory/resource | PARTIAL | caps checked before/streaming during reads, islice listing, memory sanitize/preserve; timeout post-hoc, not preemptive. Benchmark 2026-12-11: 1000-repo investigate ~34-60ms typical / ~240ms max-description, CLI ~0.2-0.47s; adversarial 3M tiny repos in 9MB: load 4.1s/466MiB -> 1.9s/251MiB after clean-only-kept fix; residual json parse-tree memory ~25x byte cap, no streaming parser |
| Deterministic replay | PASS | demo claims identical across runs (test) |
| Independent/adversarial review | PARTIAL | review held initial commit; defects fixed with regressions, re-review pending — builder is not certifier |
| Lint/typecheck/coverage | UNTESTED | ruff/mypy/bandit/etc absent in environment 2026-12-11; unavailable = UNTESTED, not passed |
| Formal methods | NOT APPLICABLE | MVP scale; invariants tested instead |
| DAST/container/IaC/EDR | NOT APPLICABLE | no server/container/telemetry |
| Supply chain | PARTIAL | zero dependencies; frameworks investigated not adopted; no SBOM/signing |
