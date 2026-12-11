"""Layer 3 intelligence: specialized agents. Deterministic MVP (no LLM dep);
model routing is an interface seam, not a bundled provider. Agents distrust
each other: critic seeks counterevidence, verification re-checks citations.
Grounding: 'snapshot:inventory' citations resolve only when research emitted
the real inventory evidence record; verification never assumes it exists."""
from __future__ import annotations
import re
from collections import Counter
from .contracts import AgentSpec, AgentResult, Finding, Permission
from .correction import correct_finding

SPECS={
 "orchestrator": AgentSpec("orchestrator","orchestrator",(),frozenset({Permission.READ,Permission.GOVERN})),
 "research": AgentSpec("research","research",("snapshot_search",),frozenset({Permission.READ})),
 "analysis": AgentSpec("analysis","analysis",(),frozenset({Permission.READ})),
 "execution": AgentSpec("execution","execution",("read_file","list_files"),frozenset({Permission.READ,Permission.EXECUTE})),
 "critic": AgentSpec("critic","critic",(),frozenset({Permission.READ})),
 "verification": AgentSpec("verification","verification",(),frozenset({Permission.READ,Permission.VERIFY})),
}
NEG=re.compile(r"\b(never|not|no|without|only|refuses?|denied|defensive)\b",re.I)
EVIDENCE_WORDS={"evidence","provenance","forensic","audit","verify","verification","calibration","guardrail"}

def research_agent(task, snapshot):
    inventory=snapshot.inventory_evidence()
    ev=[inventory]+snapshot.search(task.objective)
    retrieved=ev[1:]
    if retrieved:
        f=[Finding("research:retrieval","research",
            f"{len(retrieved)} record(s) retrieved from {snapshot.source_name} ({len(snapshot.repos)} repos in snapshot, "
            f"{snapshot.private_excluded} private excluded, truncated={snapshot.truncated}).",
            "directly_present",[e.evidence_id for e in ev],
            ["records exist that were not supplied; retrieval says nothing about them"],
            "a supplied record contradicting the count")]
    else:
        f=[Finding("research:empty","research","No records retrieved; question cannot be answered from supplied evidence.",
            "insufficient_or_contradictory",["snapshot:inventory"],
            ["snapshot empty or terms absent"],"a matching supplied record")]
    return AgentResult("research",True,f,ev).validate(SPECS["research"])

def analysis_agent(task, snapshot, evidence):
    # Aggregate claims cite the inventory record, whose scope is the whole
    # snapshot — not a few retrieved repos that cannot support the aggregate.
    repos=snapshot.repos; findings=[]
    if not repos:
        return AgentResult("analysis",True,[Finding("analysis:empty","analysis","No repos to analyze.",
            "insufficient_or_contradictory",["snapshot:inventory"],["empty snapshot"],"supplied repos")],
            []).validate(SPECS["analysis"])
    langs=Counter(str(r.get("language") or "none") for r in repos)
    top=", ".join(f"{k}={v}" for k,v in langs.most_common(5))
    findings.append(Finding("analysis:languages","analysis",f"Language distribution: {top}.",
        "directly_present",["snapshot:inventory"],
        ["language field is metadata, not code inspection"],"code-level language census"))
    descs=[str(r.get("description") or "") for r in repos]
    missing=sum(1 for d in descs if not d.strip())
    findings.append(Finding("analysis:metadata-absence","analysis",
        f"{missing}/{len(repos)} repos have no description; metadata absence is not evidence of absence of architecture.",
        "directly_present",["snapshot:inventory"],
        ["descriptions omitted for brevity","architecture documented in README instead"],
        "README inspection showing architecture terms"))
    neg=sum(1 for d in descs if NEG.search(d))
    words=Counter(re.findall(r"[a-z]+"," ".join(descs).lower()))
    ev_words=sum(words[w] for w in EVIDENCE_WORDS)
    findings.append(Finding("analysis:boundary-syntax","analysis",
        f"Boundary/negation syntax in {neg}/{len(repos)} descriptions; evidence-lexicon occurrences={ev_words}. "
        "Pattern in metadata genre only; no trait or authorship inference licensed.",
        "plausible_explanation",["snapshot:inventory"],
        ["shared drafting templates (single ordinary cause)","genre constraint of short descriptions","deliberate encoding"],
        "per-author separated corpora above sample floor"))
    stamps=sorted(str(r.get("last_commit_at") or r.get("pushed_at") or "") for r in repos)
    stamps=[s for s in stamps if s]
    if len(stamps)>=5:
        days=Counter(s[:10] for s in stamps); day,count=days.most_common(1)[0]
        if count>=5:
            findings.append(Finding("analysis:bulk-touch","analysis",
                f"{count} repos share last-activity date {day}; concentration observed, cause not established.",
                "directly_present",["snapshot:inventory"],
                ["migration/snapshot script","bulk maintenance","consolidation","coincidence in small sample"],
                "head-commit diffs from that window"))
    return AgentResult("analysis",True,findings,[]).validate(SPECS["analysis"])

def critic_agent(task, snapshot, findings, evidence=None):
    """Critic runs the pattern-based correction loop over each producer
    finding (never its own: self-correction is rejected by the loop).
    Structured correction.v1 records ride on AgentResult.corrections; a
    finding is emitted only when the loop changes a label or confirms a
    failure, so routine no-failure passes add records, not noise. The loop
    is deterministic, read-only, and cannot authorize or write anything."""
    if evidence is None:
        evidence=[snapshot.inventory_evidence()]
    out=[]; corrections=[]
    for f in findings[:50]:  # bounded pass; coverage finding states the cap
        if f.label=="directly_present" and not f.citations:
            out.append(Finding(f"critic:{f.finding_id}","critic",f"Finding {f.finding_id} claims presence without citation.",
                "insufficient_or_contradictory",[],["citation omitted in transit"],"citation supplied"))
        if f.producer=="critic":
            continue
        result=correct_finding(f, evidence, critic_id="critic")
        corrections.append(result.to_dict())
        if result.label_change!="unchanged" or result.outcome=="confirmed_failure":
            resolved=result.evidence_comparison["resolved"]
            label=result.reassessed_label
            if label in ("directly_present","logically_established") and not resolved:
                label="insufficient_or_contradictory"
            out.append(Finding(f"critic:correction:{f.finding_id}","critic",
                f"Correction loop on {f.finding_id}: outcome={result.outcome}, "
                f"label {result.original_label} -> {result.reassessed_label} "
                f"({result.label_change}); contradicting="
                f"{result.evidence_comparison['contradicting'][:3]}. "
                "Pattern-based reassessment against cited evidence, not a verdict.",
                label, resolved, result.competing_explanations,
                "source evidence resolving the contradicting pattern"))
    out.append(Finding("critic:coverage","critic",
        f"Coverage cap: {len(snapshot.repos)} repos analyzed; correction loop bounded to first 50 producer findings; "
        "conclusions do not extend beyond supplied snapshot. "
        "Multi-author metadata invalidates single-writer attribution without per-commit separation.",
        "plausible_explanation",["snapshot:inventory"],
        ["snapshot is complete for the question","authorship is single-writer (must be shown, not assumed)"],
        "complete authenticated collection with author separation"))
    return AgentResult("critic",True,out,[],corrections=corrections).validate(SPECS["critic"])

def verification_agent(task, findings, evidence, governance):
    """Layer 6. `governance` is a VerificationFacade: check_verification only.
    Citations resolve against evidence actually emitted — nothing is assumed,
    so a fabricated established finding citing 'snapshot:inventory' with zero
    evidence emitted fails. The gate finding itself is directly_present (a
    procedural result), never self-declared logically_established."""
    checks=[]; ok=True
    ev_ids=[e.evidence_id for e in evidence]
    if len(set(ev_ids))!=len(ev_ids):
        ok=False; checks.append("duplicate evidence_ids present")
    ev_set=set(ev_ids)
    for f in findings:
        governance.check_verification(f.producer,"verification")
        bad=[c for c in f.citations if c not in ev_set]
        if bad: ok=False; checks.append(f"{f.finding_id}: unresolved citations {bad}")
        if f.label in ("directly_present","logically_established") and not f.citations:
            ok=False; checks.append(f"{f.finding_id}: established label without citation")
        if not f.competing: checks.append(f"{f.finding_id}: no competing explanation (warning)")
    claim=("Verification passed: citations resolve to emitted evidence, labels lawful, "
           "producers differ from verifier. Citation resolution is not semantic proof."
           if ok else "Verification FAILED: "+"; ".join(checks))
    citations=sorted(ev_set)[:20]
    f=Finding("verification:gate","verification",claim,
              "directly_present" if (ok and citations) else "insufficient_or_contradictory",
              citations if ok else [],
              ["verifier shares a blind spot with producers",
               "citations resolve but do not semantically support the claim"],
              "independent re-verification")
    return AgentResult("verification",ok,[f],[]).validate(SPECS["verification"])
