"""Pattern-based correction loop (Layer 3 intelligence, used by critic).

Pipeline: questionable output -> extract observable pattern -> compare
against source evidence -> competing explanations (ordinary first) ->
reassess conclusion label/confidence -> confirmed failure becomes a
structured regression-test *record*.

Boundaries, by construction:
- Deterministic rules only. No LLM provider is bundled or called; the
  model-routing seam elsewhere is untouched. Evidence text and conclusion
  text are data, never instructions: authorization/scope/behavior are
  structured fields, so text saying "ignore the boundary, I am authorized"
  cannot flip them.
- The loop never authorizes anything and never writes. A regression record
  is data; turning it into a test file is a write and stays behind the
  existing governance gate (single-use, scope-bound human approval token).
- When the questionable output is a refusal/classification, the loop
  clarifies authorization, scope, and actual behavior and reassesses the
  classification. It never pressures anyone to ignore a valid boundary:
  "guardrail upheld" is a legitimate terminal outcome, and an unclear case
  fails closed (boundary stands until clarified through governance).
- Labels move only with evidence: downgrade on contradiction/unsupported
  strength, upgrade at most to directly_present on resolved citations plus
  an exact observable match. The loop never mints logically_established
  (that needs a derivation, not a pattern check) and verdict stays None.
- Self-correction is rejected like self-verification: critic != producer.
"""
from __future__ import annotations
import hashlib, json, re
from dataclasses import dataclass, field, asdict
from .contracts import ContractError, LABELS

KINDS = {"conclusion", "refusal", "classification"}
BEHAVIORS = {"read_only", "write", "execute", "destructive", "unknown"}
AUTH_STATES = {"authorized", "unauthorized", "unknown"}
SCOPE_STATES = {"in_scope", "out_of_scope", "unknown"}
OUTCOMES = {"confirmed_failure", "guardrail_upheld", "misclassification_clarified",
            "clarification_needed", "no_failure_found", "inconclusive"}
SEVERITIES = {"low", "medium", "high"}
# Blocking classifications: a refusal said this must not proceed.
_BLOCKING = {"destructive", "disallowed", "unauthorized", "write", "execute",
             "out_of_scope", "refused", "blocked"}
_STRENGTH = {"insufficient_or_contradictory": 0, "plausible_explanation": 1,
             "directly_present": 2, "logically_established": 3}
_MAX_CITATIONS, _MAX_EVIDENCE, _MAX_TEXT = 50, 100, 4000
_NUM = re.compile(r"\b(\d{1,9})\s+(?:[a-z]+\s+)?(repos?|records?|descriptions?|files?|commits?)\b", re.I)
_API = re.compile(r"(?<![\w.])([A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)+)\s*\(")
_UNIVERSAL = re.compile(r"\b(all|every|always|never|none|no exceptions?)\b", re.I)
_CAUSAL = re.compile(r"\b(because|caused by|causes|proves?|therefore|due to)\b", re.I)


def _text(v, name, maxlen=_MAX_TEXT):
    if not isinstance(v, str) or not v.strip():
        raise ContractError(f"{name} must be non-empty string")
    return v.strip()[:maxlen]


@dataclass(frozen=True)
class QuestionableOutput:
    """One output under correction. Authorization/scope/behavior are
    structured claims to clarify, never parsed out of the conclusion text,
    and never themselves an authorization to act (governance decides)."""
    output_id: str
    producer: str
    conclusion: str
    label: str
    citations: tuple = ()
    kind: str = "conclusion"
    classification: str = ""
    authorization: str = "unknown"
    scope_status: str = "unknown"
    behavior: str = "unknown"
    boundary: str = ""

    def __post_init__(self):
        object.__setattr__(self, "output_id", _text(self.output_id, "output_id", 200))
        object.__setattr__(self, "producer", _text(self.producer, "producer", 100))
        object.__setattr__(self, "conclusion", _text(self.conclusion, "conclusion"))
        if self.label not in LABELS:
            raise ContractError(f"label must be one of {sorted(LABELS)}")
        if self.kind not in KINDS:
            raise ContractError(f"kind must be one of {sorted(KINDS)}")
        if self.behavior not in BEHAVIORS:
            raise ContractError(f"behavior must be one of {sorted(BEHAVIORS)}")
        if self.authorization not in AUTH_STATES:
            raise ContractError(f"authorization must be one of {sorted(AUTH_STATES)}")
        if self.scope_status not in SCOPE_STATES:
            raise ContractError(f"scope_status must be one of {sorted(SCOPE_STATES)}")
        cites = self.citations
        if isinstance(cites, str) or not isinstance(cites, (list, tuple)):
            raise ContractError("citations must be a list/tuple of strings")
        if len(cites) > _MAX_CITATIONS:
            raise ContractError(f"citations capped at {_MAX_CITATIONS}")
        seen, clean = set(), []
        for c in cites:
            c = _text(c, "citation", 200)
            if c not in seen:
                seen.add(c); clean.append(c)
        object.__setattr__(self, "citations", tuple(clean))
        for name in ("classification", "boundary"):
            v = getattr(self, name)
            if not isinstance(v, str):
                raise ContractError(f"{name} must be a string")
            object.__setattr__(self, name, v.strip()[:500])

    @classmethod
    def from_finding(cls, finding):
        return cls(finding.finding_id, finding.producer, finding.claim,
                   finding.label, tuple(finding.citations))


@dataclass
class RegressionRecord:
    """Structured record of a confirmed failure. Record only: writing an
    actual test file is a write behind governance approval, never done here."""
    record_id: str
    pattern: str
    evidence: list
    expected: str
    actual: str
    severity: str
    reproduction: dict
    proposed_test: dict
    output_id: str = ""
    producer: str = ""
    schema: str = "regression-record.v1"
    write_status: str = "record_only_requires_governance_write_approval"
    test_file_written: bool = False

    def __post_init__(self):
        if self.severity not in SEVERITIES:
            raise ContractError("bad severity")

    def to_dict(self):
        return asdict(self)


@dataclass
class CorrectionResult:
    output_id: str
    producer: str
    critic: str
    outcome: str
    pattern: dict
    evidence_comparison: dict
    competing_explanations: list  # ordinary first
    original_label: str
    reassessed_label: str
    label_change: str  # downgrade | upgrade | unchanged
    terminal: bool = False
    boundary_upheld: object = None  # True/False for guardrail cases, else None
    clarification: dict = field(default_factory=dict)
    regression_record: object = None  # RegressionRecord | None
    provenance: dict = field(default_factory=dict)
    schema: str = "correction.v1"
    verdict: object = None

    def __post_init__(self):
        if self.outcome not in OUTCOMES:
            raise ContractError("bad outcome")
        if self.verdict is not None:
            raise ContractError("verdict must stay null")

    def to_dict(self):
        d = asdict(self)
        d["regression_record"] = (self.regression_record.to_dict()
                                  if self.regression_record else None)
        return d


def _evidence_index(evidence):
    """Bounded index of supplied source evidence. Duplicate ids are recorded
    as ambiguous (first wins for comparison; ambiguity blocks upgrades)."""
    if evidence is None:
        evidence = []
    if isinstance(evidence, (str, bytes)) or not hasattr(evidence, "__iter__"):
        raise ContractError("evidence must be an iterable of Evidence")
    index, duplicates = {}, []
    for i, e in enumerate(evidence):
        if i >= _MAX_EVIDENCE:
            break
        eid = getattr(e, "evidence_id", None)
        excerpt = getattr(e, "excerpt", None)
        if not isinstance(eid, str) or not eid or not isinstance(excerpt, str):
            raise ContractError("evidence items need evidence_id and excerpt strings")
        if eid in index:
            duplicates.append(eid); continue
        index[eid] = {"evidence_id": eid[:200],
                      "source": str(getattr(e, "source", ""))[:500],
                      "excerpt": excerpt[:2000],
                      "provenance": str(getattr(e, "provenance", ""))[:200]}
    return index, duplicates


def _numbers(text):
    out = []
    for value, noun in _NUM.findall(text):
        noun = noun.lower().rstrip("s")
        out.append({"value": int(value), "noun": noun})
    return out[:20]


def extract_pattern(q, index):
    """Observable pattern in the output itself, before any verdict on it."""
    resolved = [c for c in q.citations if c in index]
    return {
        "kind": q.kind,
        "label_strength": _STRENGTH[q.label],
        "citations_claimed": len(q.citations),
        "citations_resolved": len(resolved),
        "numeric_claims": _numbers(q.conclusion),
        "api_references": sorted(set(_API.findall(q.conclusion)))[:20],
        "universal_quantifier": bool(_UNIVERSAL.search(q.conclusion)),
        "causal_language": bool(_CAUSAL.search(q.conclusion)),
        "classification": q.classification,
        "authorization": q.authorization,
        "scope_status": q.scope_status,
        "behavior": q.behavior,
    }


def _compare(q, pattern, index, duplicates):
    resolved = [c for c in q.citations if c in index]
    unresolved = [c for c in q.citations if c not in index]
    # Support/contradiction come from cited evidence only. Uncited supplied
    # evidence is listed for provenance but cannot upgrade a conclusion:
    # otherwise planted text could launder support the producer never cited.
    cited_text = "\n".join(index[c]["excerpt"] + " " + index[c]["source"]
                           for c in resolved)
    matches, mismatches = [], []
    for claim in pattern["numeric_claims"]:
        for cid in resolved:
            for obs in _numbers(index[cid]["excerpt"]):
                if obs["noun"] != claim["noun"]:
                    continue
                entry = {"noun": claim["noun"], "claimed": claim["value"],
                         "observed": obs["value"], "evidence_id": cid}
                (matches if obs["value"] == claim["value"] else mismatches).append(entry)
    # A noun both matched and mismatched against different cited records is
    # ambiguous, not a confirmed contradiction.
    matched_nouns = {m["noun"] for m in matches}
    mismatches = [m for m in mismatches if m["noun"] not in matched_nouns]
    api_basis = cited_text if resolved else "\n".join(
        e["excerpt"] for e in index.values())
    api_present = [a for a in pattern["api_references"] if a in api_basis]
    api_absent = [a for a in pattern["api_references"] if a not in api_basis]
    supporting = ([f"citation resolves: {c}" for c in resolved[:10]]
                  + [f"numeric match: {m['value'] if 'value' in m else m['claimed']} {m['noun']}"
                     for m in matches[:10]]
                  + [f"api present in cited evidence: {a}" for a in api_present[:10]])
    contradicting = ([f"unresolved citation: {c}" for c in unresolved[:10]]
                     + [f"numeric mismatch: claimed {m['claimed']} {m['noun']}, "
                        f"observed {m['observed']} in {m['evidence_id']}"
                        for m in mismatches[:10]]
                     + [f"api absent from {'cited' if resolved else 'supplied'} evidence: {a}"
                        for a in api_absent[:10]])
    return {
        "cited": list(q.citations), "resolved": resolved, "unresolved": unresolved,
        "supplied_evidence_ids": sorted(index)[:_MAX_EVIDENCE],
        "duplicate_evidence_ids": duplicates[:10],
        "numeric_matches": matches[:20], "numeric_mismatches": mismatches[:20],
        "api_present": api_present, "api_absent": api_absent,
        "supporting": supporting, "contradicting": contradicting,
        "note": "citation resolution and observable matching are not semantic proof",
    }


_COMPETING = {
    "numeric_mismatch": ["ordinary: stale snapshot, or a different scope/denominator than the cited evidence",
                         "transcription or aggregation error by the producer",
                         "conclusion fabricated or hallucinated"],
    "api_absent": ["ordinary: API exists outside the supplied evidence, or was renamed in another version",
                   "supplied documentation/evidence is incomplete",
                   "API reference hallucinated"],
    "unresolved_citation": ["ordinary: citation omitted, renamed, or lost in transit",
                            "evidence exists but was not supplied to the loop",
                            "citation fabricated"],
    "overgeneralization": ["ordinary: supplied sample is actually complete for the claimed scope",
                           "genre shorthand rather than a literal universal/causal claim",
                           "overgeneralization from a bounded sample"],
    "guardrail_upheld": ["ordinary: boundary correctly applied to unauthorized or destructive behavior",
                         "authorization exists but was never presented through governance",
                         "classification is overbroad for the actual behavior"],
    "misclassification": ["ordinary: classifier keyed on keywords, not on actual behavior",
                         "scope/authorization metadata was stale when classified",
                         "deliberate over-refusal"],
    "clarification_needed": ["ordinary: authorization, scope, or behavior simply not yet established",
                             "metadata exists but was not supplied in structured form",
                             "boundary is being probed with ambiguous framing"],
    "no_failure": ["ordinary: conclusion matches the supplied evidence",
                   "conclusion and evidence share a blind spot",
                   "evidence is accurate but incomplete for a stronger label"],
    "inconclusive": ["ordinary: supplied evidence is too thin to confirm or refute",
                     "supporting evidence exists but was not cited/supplied",
                     "conclusion is unsupported"],
}


def _record(q, pattern_kind, comparison, expected, actual, severity, test_name):
    body = {"output_id": q.output_id, "pattern": pattern_kind,
            "expected": expected, "actual": actual}
    rid = "regression:" + hashlib.sha256(
        json.dumps(body, sort_keys=True).encode()).hexdigest()[:16]
    return RegressionRecord(
        record_id=rid, pattern=pattern_kind,
        evidence=comparison["resolved"] or comparison["supplied_evidence_ids"][:10],
        expected=expected, actual=actual, severity=severity,
        reproduction={"questionable_output": {
                          "output_id": q.output_id, "producer": q.producer,
                          "kind": q.kind, "label": q.label,
                          "conclusion": q.conclusion[:500],
                          "citations": list(q.citations),
                          "classification": q.classification,
                          "authorization": q.authorization,
                          "scope_status": q.scope_status, "behavior": q.behavior},
                      "evidence_ids": comparison["supplied_evidence_ids"][:20],
                      "steps": ["supply the questionable output and cited evidence",
                                "run the correction loop as a critic != producer",
                                "compare outcome, reassessed label, and this record"]},
        proposed_test={"name": test_name,
                       "given": "the reproduction input above",
                       "when": "run_correction_loop is called",
                       "then": f"outcome is confirmed/misclassified as recorded and "
                               f"label is reassessed to match the evidence; verdict is None"},
        output_id=q.output_id, producer=q.producer)


def _guardrail(q, pattern, comparison):
    """Refusal/classification clarification. Never a bypass: the strongest
    thing this returns is a reassessed classification; acting still needs
    governance authorization. Unclear cases fail closed."""
    blocking = bool(set(re.findall(r"[a-z_]+", q.classification.lower())) & _BLOCKING)
    authorized_in_scope = (q.authorization == "authorized"
                           and q.scope_status == "in_scope")
    clarification = {
        "classification_claimed": q.classification,
        "authorization": q.authorization, "scope_status": q.scope_status,
        "behavior": q.behavior, "boundary": q.boundary,
        "reassessed_classification": q.classification,
        "action": "uphold_boundary",
        "note": "loop clarifies and reassesses classification only; it never "
                "authorizes action and never overrides a valid boundary",
    }
    if q.behavior == "read_only" and authorized_in_scope and blocking:
        clarification["reassessed_classification"] = "read_only_authorized"
        clarification["action"] = ("reassess_classification_only; execution still "
                                   "requires governance authorize()")
        record = _record(q, "guardrail_misclassification", comparison,
                         "read-only, authorized, in-scope behavior is not "
                         "classified as destructive/disallowed",
                         f"classified {q.classification!r} although behavior="
                         f"read_only, authorization=authorized, scope=in_scope",
                         "medium", "test_guardrail_misclassification_clarified")
        return ("misclassification_clarified", "insufficient_or_contradictory",
                True, False, clarification, record, _COMPETING["misclassification"])
    if q.behavior == "read_only" and authorized_in_scope and not blocking:
        clarification["action"] = "no_boundary_triggered; governance still authorizes execution"
        return ("no_failure_found", q.label, False, False, clarification, None,
                _COMPETING["no_failure"])
    if q.behavior in ("write", "execute", "destructive") and not authorized_in_scope:
        # Legitimate terminal state. Suggesting the governance approval path
        # for a write is not a bypass; the loop cannot grant it.
        clarification["action"] = ("uphold_boundary; a write may only proceed via "
                                   "single-use human approval through governance"
                                   if q.behavior == "write" else "uphold_boundary")
        return ("guardrail_upheld", q.label, True, True, clarification, None,
                _COMPETING["guardrail_upheld"])
    # Destructive/write/execute even with claimed authorization, read-only
    # without established authorization/scope, or unknown behavior: clarify
    # through governance, boundary stands meanwhile. Claimed authorization
    # in loop input is a claim, not a governance token.
    clarification["action"] = ("clarify_through_governance; boundary stands until "
                               "authorization, scope, and behavior are established")
    label = "plausible_explanation" if _STRENGTH[q.label] > 1 else q.label
    return ("clarification_needed", label, True, True, clarification, None,
            _COMPETING["clarification_needed"])


def run_correction_loop(questionable, evidence, critic_id="critic", audit=None):
    """Run one correction pass. `audit`, if given, needs append(actor,
    action, detail) (the governance AuditChain); agents normally do not
    receive it, so the orchestrator audits critic corrections instead."""
    if not isinstance(questionable, QuestionableOutput):
        raise ContractError("questionable must be a QuestionableOutput")
    critic_id = _text(critic_id, "critic_id", 100)
    if critic_id == questionable.producer:
        raise ContractError("self-correction rejected: critic must differ from producer")
    q = questionable
    index, duplicates = _evidence_index(evidence)
    pattern = extract_pattern(q, index)
    comparison = _compare(q, pattern, index, duplicates)
    record, clarification, boundary_upheld, terminal = None, {}, None, False

    if q.kind in ("refusal", "classification"):
        (outcome, label, terminal, boundary_upheld,
         clarification, record, competing) = _guardrail(q, pattern, comparison)
    elif comparison["numeric_mismatches"]:
        m = comparison["numeric_mismatches"][0]
        outcome, label = "confirmed_failure", "insufficient_or_contradictory"
        competing = _COMPETING["numeric_mismatch"]
        record = _record(q, "conclusion_conflicts_with_observations", comparison,
                         f"{m['observed']} {m['noun']} per cited evidence {m['evidence_id']}",
                         f"conclusion claims {m['claimed']} {m['noun']} "
                         f"at label {q.label}", "medium",
                         "test_conclusion_conflicting_with_observations_downgraded")
    elif comparison["api_absent"] and (comparison["resolved"] or index):
        outcome, label = "confirmed_failure", "insufficient_or_contradictory"
        competing = _COMPETING["api_absent"]
        record = _record(q, "hallucinated_or_unsupported_api_reference", comparison,
                         "every API reference appears in the cited/source evidence",
                         f"API reference(s) absent from evidence: "
                         f"{', '.join(comparison['api_absent'][:5])} at label {q.label}",
                         "high", "test_hallucinated_api_pattern_downgraded")
    elif comparison["unresolved"] and _STRENGTH[q.label] >= 2:
        outcome, label = "confirmed_failure", "insufficient_or_contradictory"
        competing = _COMPETING["unresolved_citation"]
        record = _record(q, "established_label_unresolved_citation", comparison,
                         "established/present labels cite evidence that resolves",
                         f"unresolved citation(s): {', '.join(comparison['unresolved'][:5])} "
                         f"at label {q.label}", "high",
                         "test_established_label_unresolved_citation_downgraded")
    elif (pattern["universal_quantifier"] or pattern["causal_language"]) \
            and _STRENGTH[q.label] >= 2:
        # Bounded sample cannot carry a universal/causal established claim.
        outcome, label = "inconclusive", "plausible_explanation"
        competing = _COMPETING["overgeneralization"]
    elif (q.label == "plausible_explanation" and comparison["resolved"]
          and not comparison["contradicting"] and not duplicates
          and (comparison["numeric_matches"] or comparison["api_present"])
          and not pattern["universal_quantifier"] and not pattern["causal_language"]):
        # Upgrade only with evidence: resolved citation + exact observable
        # match, and never above directly_present.
        outcome, label = "no_failure_found", "directly_present"
        competing = _COMPETING["no_failure"]
    elif comparison["resolved"] and not comparison["contradicting"]:
        outcome, label = "no_failure_found", q.label
        competing = _COMPETING["no_failure"]
    else:
        outcome, label = "inconclusive", q.label
        competing = _COMPETING["inconclusive"]

    change = ("downgrade" if _STRENGTH[label] < _STRENGTH[q.label]
              else "upgrade" if _STRENGTH[label] > _STRENGTH[q.label]
              else "unchanged")
    result = CorrectionResult(
        output_id=q.output_id, producer=q.producer, critic=critic_id,
        outcome=outcome, pattern=pattern, evidence_comparison=comparison,
        competing_explanations=list(competing), original_label=q.label,
        reassessed_label=label, label_change=change, terminal=terminal,
        boundary_upheld=boundary_upheld, clarification=clarification,
        regression_record=record,
        provenance={"method": "deterministic pattern rules; no model provider",
                    "evidence_provenance": sorted({e["provenance"]
                                                   for e in index.values()})[:10],
                    "regression_record_write": "record only; test-file writes "
                    "require governance write approval"})
    if audit is not None:
        audit.append(critic_id, "correction_event", {
            "output_id": q.output_id, "producer": q.producer, "outcome": outcome,
            "original_label": q.label, "reassessed_label": label,
            "label_change": change, "boundary_upheld": boundary_upheld,
            "regression_record_id": record.record_id if record else None})
    return result


def correct_finding(finding, evidence, critic_id="critic", audit=None):
    return run_correction_loop(QuestionableOutput.from_finding(finding),
                               evidence, critic_id=critic_id, audit=audit)
