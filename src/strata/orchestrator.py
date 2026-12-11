"""Layer 4 planning/orchestration + control loop with mandatory stopping.
objective -> context -> plan -> select -> execute authorized -> evidence ->
verification gate -> retry budget -> escalate/final. Planning cannot bypass
governance: every agent run is authorized; writes are never in the plan.
Capability narrowing: each agent gets a snapshot copy; verification gets a
facade exposing only check_verification. Cooperative contracts, not a sandbox.
Timeout is post-hoc and cooperative: elapsed time is checked after an agent
returns; it does not preempt a hung agent (no safe stdlib preemption)."""
from __future__ import annotations
import copy, inspect, time
from .contracts import Task, Permission, ContractError
from .governance import Governance, PolicyError
from .memory import MemoryStore
from .containment import VerificationPath, assess_independence
from . import agents

class Orchestrator:
    def __init__(self, governance=None, memory=None, agent_fns=None):
        self.gov=governance or Governance(); self.memory=memory or MemoryStore()
        # Registered specs are the authoritative boundary (I1/I2): a forged
        # or widened spec presented later is rejected by authorize().
        for spec in agents.SPECS.values(): self.gov.register_agent(spec)
        self.agent_fns=agent_fns or {}  # test seam: replace an agent fn
    def _run(self, name, fn, *args):
        spec=agents.SPECS[name]
        self.gov.authorize(spec, Permission.READ, scope=name)
        start=time.monotonic()
        result=fn(*args)  # post-hoc timeout: cannot preempt a hung agent
        elapsed=time.monotonic()-start
        if elapsed > spec.timeout_s:
            raise ContractError(f"{name} exceeded post-hoc timeout {spec.timeout_s}s "
                                f"(elapsed {elapsed:.3f}s; cooperative, not preemptive)")
        result.validate(spec)
        self.gov.audit.append(name,"agent_completed",{"ok":result.ok,"findings":len(result.findings)})
        return result
    def _audit_report(self):
        # Anchor is reported for external comparison; verifying against our
        # own head is a consistency check, not truncation proof.
        return self.gov.audit.verify(expected_head=self.gov.audit.head,
                                     expected_entries=len(self.gov.audit.entries))
    def investigate(self, question, snapshot):
        if not isinstance(question,str) or not question.strip():
            raise ContractError("question required")
        task=Task("investigate-1", question[:4000], "investigate", retry_budget=2)
        self.gov.audit.append("orchestrator","objective_received",{"question":task.objective[:200]})
        plan=["research","analysis","critic","verification"]
        self.gov.audit.append("orchestrator","plan",{"steps":plan,"retry_budget":task.retry_budget})
        attempts=0; last_error=""; corrections=[]
        while attempts<=task.retry_budget:
            attempts+=1; corrections=[]  # per-attempt; audit keeps history
            try:
                research=self._run("research", self.agent_fns.get("research",agents.research_agent),
                                   task, snapshot.view())
                analysis=self._run("analysis", self.agent_fns.get("analysis",agents.analysis_agent),
                                   task, snapshot.view(), copy.deepcopy(research.evidence))
                findings=copy.deepcopy(research.findings+analysis.findings)
                critic_fn=self.agent_fns.get("critic",agents.critic_agent)
                # Critic correction loop compares against source evidence;
                # legacy 3-arg critic test doubles keep working.
                try: critic_arity=len(inspect.signature(critic_fn).parameters)
                except (TypeError,ValueError): critic_arity=4
                critic_args=(task, snapshot.view(), copy.deepcopy(findings),
                             copy.deepcopy(research.evidence)) if critic_arity>=4 else \
                            (task, snapshot.view(), copy.deepcopy(findings))
                critic=self._run("critic", critic_fn, *critic_args)
                corrections=critic.corrections
                for c in corrections:
                    # Audit/provenance for correction events. Critic itself
                    # never receives governance/audit (capability narrowing).
                    self.gov.audit.append("critic","correction_event",{
                        "output_id":c.get("output_id"),"producer":c.get("producer"),
                        "outcome":c.get("outcome"),"original_label":c.get("original_label"),
                        "reassessed_label":c.get("reassessed_label"),
                        "label_change":c.get("label_change"),
                        "boundary_upheld":c.get("boundary_upheld"),
                        "regression_record_id":(c.get("regression_record") or {}).get("record_id")})
                findings=findings+critic.findings
                verification=self._run("verification",
                    self.agent_fns.get("verification",agents.verification_agent),
                    task, copy.deepcopy(findings), copy.deepcopy(research.evidence),
                    self.gov.verification_facade())
                findings=findings+verification.findings
                if not verification.ok:
                    # Control loop: verification failure retries within budget,
                    # then escalates to a human. It is never a final report.
                    detail=verification.findings[0].claim if verification.findings else "no detail"
                    raise ContractError(f"verification failed: {detail}"[:500])
                self.memory.data["runs"]=min(self.memory.data["runs"]+1,10**6)
                self.memory.record("success",
                    f"investigate attempts={attempts} verified=True","orchestrator")
                self.gov.audit.append("orchestrator","final",
                                      {"attempts":attempts,"verified":True})
                return {
                  "question":task.objective,"verdict":None,"attempts":attempts,
                  "snapshot":{"source":snapshot.source_name,"sha256":snapshot.sha256,
                              "repos":len(snapshot.repos),"private_excluded":snapshot.private_excluded,
                              "truncated":snapshot.truncated},
                  "evidence":[e.to_dict() for e in research.evidence],
                  "corrections":corrections,
                  "interpretations":[f.to_dict() for f in findings],
                  "verification":{"passed":True,"verifier":"verification",
                                  "producers":sorted({f.producer for f in findings
                                                      if f.producer!="verification"})},
                  "verification_independence":assess_independence(
                      VerificationPath("producers","deterministic","snapshot","none"),
                      VerificationPath("verification","deterministic","snapshot","none")),
                  "audit":self._audit_report(),
                  "memory":self.memory.summary(),  # post-increment
                  "timeout":"post-hoc cooperative check after agent return; not preemptive",
                  "uncertainty":"labels: directly_present/logically_established/plausible_explanation/insufficient_or_contradictory; no verdict",
                }
            except PolicyError:
                raise  # governance failures are not retryable and cannot be planned around
            except Exception as e:
                last_error=f"{type(e).__name__}: {e}"[:500]
                self.gov.audit.append("orchestrator","attempt_failed",
                                      {"attempt":attempts,"error":last_error})
                self.memory.record("failure",last_error,"orchestrator")
        self.gov.audit.append("orchestrator","escalate_human",{"error":last_error})
        return {"question":task.objective,"verdict":None,"attempts":attempts,
                "escalated_to_human":True,"error":last_error,
                "verification":{"passed":False,"verifier":"verification"},
                "verification_independence":assess_independence(
                    VerificationPath("producers","deterministic","snapshot","none"),
                    VerificationPath("verification","deterministic","snapshot","none")),
                "corrections":corrections,
                "audit":self._audit_report(),"memory":self.memory.summary(),
                "timeout":"post-hoc cooperative check after agent return; not preemptive"}
