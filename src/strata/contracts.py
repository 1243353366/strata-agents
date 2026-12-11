"""Layer contracts: typed dataclasses + validation. No layer imports agents."""
from __future__ import annotations
from dataclasses import dataclass, field, asdict
from enum import Enum
import json, math

LABELS = {"directly_present","logically_established","plausible_explanation","insufficient_or_contradictory"}

class Permission(Enum):
    READ = "read"; WRITE = "write"; EXECUTE = "execute"; VERIFY = "verify"; GOVERN = "govern"

class ContractError(ValueError): pass

def _s(v, name, maxlen=4000):
    if not isinstance(v, str) or not v.strip(): raise ContractError(f"{name} must be non-empty string")
    return v.strip()[:maxlen]

@dataclass(frozen=True)
class AgentSpec:
    agent_id: str; role: str; tools: tuple = (); permissions: frozenset = frozenset({Permission.READ})
    timeout_s: float = 30.0; input_schema: str = "task.v1"; output_schema: str = "finding.v1"
    def __post_init__(self):
        _s(self.agent_id,"agent_id",100); _s(self.role,"role",100)
        if not isinstance(self.timeout_s,(int,float)) or isinstance(self.timeout_s,bool) or not math.isfinite(self.timeout_s) or not (0 < self.timeout_s <= 3600):
            raise ContractError("timeout_s out of range")
        if not all(isinstance(p,Permission) for p in self.permissions): raise ContractError("bad permission")
        if not all(isinstance(t,str) and t for t in self.tools): raise ContractError("bad tool")

@dataclass(frozen=True)
class Task:
    task_id: str; objective: str; kind: str = "investigate"; retry_budget: int = 2
    def __post_init__(self):
        _s(self.task_id,"task_id",100); _s(self.objective,"objective")
        if not isinstance(self.retry_budget,int) or isinstance(self.retry_budget,bool) or not (0 <= self.retry_budget <= 10):
            raise ContractError("retry_budget 0..10")

@dataclass
class Evidence:
    evidence_id: str; source: str; excerpt: str; provenance: str = "snapshot"
    def __post_init__(self):
        self.evidence_id=_s(self.evidence_id,"evidence_id",200); self.source=_s(self.source,"source",500)
        if not isinstance(self.excerpt,str): raise ContractError("excerpt str")
        self.excerpt=self.excerpt[:2000]
    def to_dict(self): return asdict(self)

@dataclass
class Finding:
    finding_id: str; producer: str; claim: str; label: str; citations: list = field(default_factory=list)
    competing: list = field(default_factory=list); falsifier: str = ""
    def __post_init__(self):
        self.finding_id=_s(self.finding_id,"finding_id",200); self.producer=_s(self.producer,"producer",100)
        self.claim=_s(self.claim,"claim")
        if self.label not in LABELS: raise ContractError(f"label must be one of {sorted(LABELS)}")
        if self.label in ("directly_present","logically_established") and not self.citations:
            raise ContractError("established/present findings require citations")
        if not all(isinstance(c,str) and c for c in self.citations): raise ContractError("bad citation")
    def to_dict(self): return asdict(self)

@dataclass
class AgentResult:
    agent_id: str; ok: bool; findings: list = field(default_factory=list); evidence: list = field(default_factory=list); error: str = ""
    corrections: list = field(default_factory=list)  # correction.v1 dicts (critic)
    def validate(self, spec: AgentSpec):
        if self.agent_id != spec.agent_id: raise ContractError("result agent mismatch")
        for f in self.findings:
            if f.producer != self.agent_id: raise ContractError("finding producer mismatch")
        if not isinstance(self.corrections,list) or len(self.corrections)>100:
            raise ContractError("corrections must be a list of at most 100 records")
        for c in self.corrections:
            if not isinstance(c,dict) or c.get("schema")!="correction.v1":
                raise ContractError("correction records must be correction.v1 dicts")
            if c.get("verdict") is not None: raise ContractError("correction verdict must stay null")
            if c.get("critic")!=self.agent_id: raise ContractError("correction critic mismatch")
            try: blob=json.dumps(c,allow_nan=False)
            except (TypeError,ValueError,RecursionError): raise ContractError("correction not strict-JSON")
            if len(blob)>50000: raise ContractError("correction record too large")
        return self
    def to_dict(self):
        return {"agent_id":self.agent_id,"ok":self.ok,"error":self.error,
                "findings":[f.to_dict() for f in self.findings],"evidence":[e.to_dict() for e in self.evidence],
                "corrections":self.corrections}
