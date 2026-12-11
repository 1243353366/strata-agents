"""Layer 7 governance: permissions, policy, audit hash-chain, approval.
Capability narrowing: agents never receive the full Governance object.
Verification receives a facade exposing only check_verification — it cannot
mint approvals or authorize. This is a cooperative contract for in-process
agents, not a sandbox against malicious code running in the same process."""
from __future__ import annotations
import hashlib, json, secrets, time
from .contracts import Permission, AgentSpec, ContractError

class PolicyError(PermissionError): pass

def _canon(x):
    try:
        return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)
    except (ValueError,TypeError,RecursionError) as e:
        raise ContractError(f"audit detail not strict-JSON serializable: {type(e).__name__}")

_ENTRY_KEYS={"seq","ts","actor","action","detail","prev","hash"}

class AuditChain:
    """Hash-chained audit log. Proves handling/order, not truth of entries.
    Truncation is detectable only against an anchor (head/entries) recorded
    outside this process and compared later; self-comparison proves nothing."""
    def __init__(self): self.entries=[]
    def append(self, actor, action, detail=None):
        if detail is None: detail={}
        if not isinstance(detail,dict): raise ContractError("audit detail must be a dict")
        prev=self.entries[-1]["hash"] if self.entries else "0"*64
        body={"seq":len(self.entries),"ts":round(time.time(),3),"actor":str(actor)[:100],
              "action":str(action)[:100],"detail":detail,"prev":prev}
        body["hash"]=hashlib.sha256(_canon(body).encode()).hexdigest()
        self.entries.append(body); return body
    @property
    def head(self): return self.entries[-1]["hash"] if self.entries else "0"*64
    def verify(self, expected_head=None, expected_entries=None):
        prev="0"*64
        for i,e in enumerate(self.entries):
            if not isinstance(e,dict) or set(e)!=_ENTRY_KEYS:
                return {"valid":False,"reason":"entry fields mismatch (extra/missing fields)"}
            if e.get("seq")!=i or e.get("prev")!=prev:
                return {"valid":False,"reason":"sequence/prev mismatch"}
            body={k:v for k,v in e.items() if k!="hash"}  # hash the full entry
            try: digest=hashlib.sha256(_canon(body).encode()).hexdigest()
            except ContractError: return {"valid":False,"reason":"entry not strict-JSON"}
            if digest!=e.get("hash"): return {"valid":False,"reason":"hash mismatch"}
            prev=e["hash"]
        if expected_head is not None and expected_head!=prev:
            return {"valid":False,"reason":"head mismatch (truncation?)"}
        if expected_entries is not None and expected_entries!=len(self.entries):
            return {"valid":False,"reason":"entry count mismatch"}
        return {"valid":True,"entries":len(self.entries),"head":prev,
                "truncation_check":"checked_against_supplied_anchor"
                    if (expected_head is not None or expected_entries is not None)
                    else "not_checked_no_anchor",
                "anchor_note":"record head+entries outside this process and compare "
                              "later; comparing the chain to itself cannot detect truncation"}

class VerificationFacade:
    """The only governance surface verification receives. No issue_approval,
    no authorize, no audit mutation."""
    __slots__=("_gov",)
    def __init__(self,gov): self._gov=gov
    def check_verification(self, producer_id, verifier_id):
        return self._gov.check_verification(producer_id,verifier_id)

class Governance:
    """Writes denied by default. Approval token is single-use, scoped, expiring.
    Token is issued only via issue_approval(), representing human approval in MVP;
    CLI never auto-issues and agents never receive this object.
    Self-verification always rejected."""
    def __init__(self, audit=None):
        self.audit=audit or AuditChain(); self._approvals={}
        self._registered={}  # agent_id -> authoritative AgentSpec (I1/I2)
    def verification_facade(self): return VerificationFacade(self)
    def register_agent(self, spec):
        """Register the authoritative spec for an agent. First registration
        wins: re-registering a different spec (wider permissions/tools) is a
        boundary-rewrite attempt and is rejected; identical is idempotent.
        Agents never receive Governance, so they cannot call this."""
        existing=self._registered.get(spec.agent_id)
        if existing is not None and existing!=spec:
            self.audit.append(spec.agent_id,"boundary_rewrite_rejected",
                              {"registered_permissions":sorted(p.value for p in existing.permissions),
                               "presented_permissions":sorted(p.value for p in spec.permissions)})
            raise PolicyError(f"boundary rewrite rejected for {spec.agent_id}: "
                              "registered spec is authoritative")
        self._registered[spec.agent_id]=spec
        return spec
    def policy_snapshot(self):
        """Copy of the registered policy; mutating it changes nothing."""
        return {aid:{"role":s.role,"tools":list(s.tools),
                     "permissions":sorted(p.value for p in s.permissions)}
                for aid,s in self._registered.items()}
    def authorize(self, spec: AgentSpec, permission: Permission, approval_token=None, scope=""):
        registered=self._registered.get(spec.agent_id)
        if registered is not None and registered!=spec:
            # Forged/widened spec: no agent grants itself authority (I1).
            self.audit.append(spec.agent_id,"self_grant_rejected",
                              {"permission":permission.value,"scope":scope})
            raise PolicyError(f"self-grant rejected for {spec.agent_id}: "
                              "presented spec differs from registered boundary")
        if permission not in spec.permissions:
            self.audit.append(spec.agent_id,"authorize_denied",{"permission":permission.value,"scope":scope})
            raise PolicyError(f"{spec.agent_id} lacks {permission.value}")
        if permission is Permission.WRITE:
            rec=self._approvals.get(approval_token) if approval_token else None
            if rec and rec["expires"]<time.time():
                self._approvals.pop(approval_token,None); rec=None  # expired: burn
            if not rec or rec["scope"]!=scope:
                # Wrong scope does NOT burn the token; it may still be used
                # for its issued scope. Missing/expired tokens are denied.
                self.audit.append(spec.agent_id,"write_denied_no_approval",{"scope":scope})
                raise PolicyError("write requires valid single-use human approval token for scope")
            self._approvals.pop(approval_token,None)  # single use: burn on success
        self.audit.append(spec.agent_id,"authorize_ok",{"permission":permission.value,"scope":scope})
        return True
    def issue_approval(self, scope, ttl_s=300):
        if not scope or not isinstance(scope,str): raise ContractError("scope required")
        if not isinstance(ttl_s,(int,float)) or isinstance(ttl_s,bool):
            raise ContractError("ttl_s must be a number")
        token=secrets.token_urlsafe(24)
        self._approvals[token]={"scope":scope,"expires":time.time()+min(max(ttl_s,1),3600)}
        self.audit.append("human","approval_issued",{"scope":scope})
        return token
    def check_verification(self, producer_id, verifier_id):
        if producer_id==verifier_id:
            self.audit.append(verifier_id,"self_verification_rejected",{"producer":producer_id})
            raise PolicyError("self-verification rejected: verifier must differ from producer")
        return True
