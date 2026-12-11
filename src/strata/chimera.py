"""Project Chimera: experimental investigative organism (deterministic MVP).

Not conscious, no feelings. Competing instincts as reasoning passes that
disagree in gradients, evidence-backed. Structured rationale traces are
generated explanations, not hidden chain-of-thought.
"""
from __future__ import annotations
import json, math, re
from dataclasses import dataclass, field, asdict

ROLES = ("detective","skeptic","archivist","contrarian","judge")
LABELS=("directly_present","logically_established","plausible_explanation","insufficient_or_contradictory")
EVIDENCE_STATES=("observed","strongly_supported","supported","plausible","unresolved","contradicted")
MAX_MEMORY=100; MAX_CITATIONS=20; MAX_RATIONALE=10
PERSONALITIES = {
 "A": {"name":"Pattern Hunter","pattern":0.9,"skepticism":0.35,"synthesis":0.5,"speed":0.7},
 "B": {"name":"Skeptic","pattern":0.45,"skepticism":0.95,"synthesis":0.45,"speed":0.4},
 "C": {"name":"Synthesizer","pattern":0.65,"skepticism":0.65,"synthesis":0.95,"speed":0.55},
}
DEFECT = ("error","bug","fail","crash","vulnerab","bypass","leak","broken","contradict","missing","unauthorized")
HARMLESS = ("todo","temporary","magic","sorry","do not touch","generated","template","boilerplate")
def _clamp(x): return max(0.0,min(1.0,float(x)))
def _bounded(v,name):
    if isinstance(v,bool) or not isinstance(v,(int,float)) or not math.isfinite(v) or not 0<=v<=1:
        raise ValueError(f"{name} must be finite 0..1")
    return float(v)

@dataclass
class EvidenceItem:
    evidence_id:str; text:str; source:str="synthetic"; kind:str="artifact"
    def __post_init__(self):
        if not isinstance(self.evidence_id,str) or not self.evidence_id.strip(): raise ValueError("evidence_id")
        if not isinstance(self.text,str): raise ValueError("text")
        self.evidence_id=self.evidence_id[:200]; self.text=self.text[:2000]
        self.source=str(self.source)[:200]; self.kind=str(self.kind)[:100]
    def defect_signal(self):
        t=self.text.lower(); d=sum(k in t for k in DEFECT); h=sum(k in t for k in HARMLESS)
        return _clamp(0.15+0.22*d-0.12*h)

@dataclass
class Claim:
    role:str; stance:float; confidence:float; label:str; claim:str
    citations:list=field(default_factory=list); rationale:list=field(default_factory=list)
    def __post_init__(self):
        if self.role not in ROLES: raise ValueError("role")
        if not -1<=self.stance<=1: raise ValueError("stance -1..1")
        _bounded(self.confidence,"confidence")
        if self.label not in LABELS: raise ValueError("label allowlist")
        if not isinstance(self.claim,str): raise ValueError("claim")
        self.claim=self.claim[:1000]; self.citations=[str(c)[:200] for c in list(self.citations)[:MAX_CITATIONS]]
        self.rationale=[str(r)[:500] for r in list(self.rationale)[:MAX_RATIONALE]]
        if self.label in ("directly_present","logically_established") and not self.citations:
            raise ValueError("established requires citations")
    def to_dict(self): return asdict(self)

@dataclass
class Curiosity:
    unknown:str; why:str; resolve:str; disprove:str; importance:float; uncertainty:float; usefulness:float
    def __post_init__(self):
        for n in ("importance","uncertainty","usefulness"): _bounded(getattr(self,n),n)
        self.unknown=str(self.unknown)[:500]; self.why=str(self.why)[:500]; self.resolve=str(self.resolve)[:500]; self.disprove=str(self.disprove)[:500]
    @property
    def score(self): return round(self.importance*self.uncertainty*self.usefulness,6)
    def to_dict(self): d=asdict(self); d["score_C_IxUxR"]=self.score; return d

def epistemic_update(belief, *, social_disagreement=0.0, contradictory_evidence=0.0, supporting_evidence=0.0):
    """Stubbornness vs rigidity: social pressure moves little, evidence moves much."""
    b=_bounded(belief,"belief")
    for n,v in [("social",social_disagreement),("contradictory",contradictory_evidence),("supporting",supporting_evidence)]: _bounded(v,n)
    social_move=0.05*social_disagreement*(0.5-b)  # bounded tiny pull toward uncertainty
    evidence_move=0.55*supporting_evidence*(1-b)-0.65*contradictory_evidence*b
    return round(_clamp(b+social_move+evidence_move),6)

class BeliefTracker:
    """Cumulative social-pressure cap: repeated disagreement cannot erode belief unboundedly."""
    MAX_CUMULATIVE_SOCIAL=0.05
    def __init__(self,belief): self.belief=_bounded(belief,"belief"); self.social_used=0.0
    def update(self,social_disagreement=0.0,contradictory_evidence=0.0,supporting_evidence=0.0):
        before=self.belief
        # social component alone, capped cumulatively
        social_only=epistemic_update(before,social_disagreement=social_disagreement)
        move=social_only-before; allowed=max(0.0,self.MAX_CUMULATIVE_SOCIAL-self.social_used)
        if abs(move)>allowed: move=math.copysign(allowed,move)
        self.social_used+=abs(move)
        self.belief=epistemic_update(_clamp(before+move),contradictory_evidence=contradictory_evidence,supporting_evidence=supporting_evidence)
        return self.belief

@dataclass
class LearningRecord:
    record_id:str; previous:str; failure:str; correction:str; regression:str
    def to_dict(self): return asdict(self)

class ExperimentalMemory:
    def __init__(self): self.records=[]
    def record_mistake(self,previous,failure,correction,regression):
        r=LearningRecord(f"CHIMERA-{len(self.records)+1:04d}",str(previous)[:500],str(failure)[:500],str(correction)[:500],str(regression)[:500])
        self.records.append(r); self.records=self.records[-MAX_MEMORY:]; return r
    def to_dict(self): return {"records":[r.to_dict() for r in self.records],"count":len(self.records)}

def debate(evidence, personality="C"):
    if personality not in PERSONALITIES: raise ValueError("personality A/B/C")
    p=PERSONALITIES[personality]; ev=list(evidence)[:200]
    if not ev:
        return [Claim("judge",0,0.2,"insufficient_or_contradictory","No evidence supplied; investigation cannot establish a pattern.",[],["empty evidence set"])]
    sig=[e.defect_signal() for e in ev]; mean=sum(sig)/len(sig)
    top=sorted(ev,key=lambda e:-e.defect_signal())[:3]; cites=[e.evidence_id for e in top]
    detective_stance=_clamp(mean*p["pattern"]+0.25)*2-1
    claims=[
     Claim("detective",round(detective_stance,3),round(_clamp(0.35+0.5*mean),3),"plausible_explanation",
       f"Pattern signal mean {mean:.2f} across {len(ev)} artifacts; strongest in {', '.join(cites)}.",cites,
       [f"persona prompt: Detective finds connections (pattern weight {p['pattern']})",f"defect-signal mean={mean:.3f}"]),
     Claim("skeptic",round(detective_stance*(1-p["skepticism"]),3),round(_clamp(0.4+0.4*p["skepticism"]),3),"plausible_explanation",
       "Connection may be coincidence, template, or harmless weirdness; signal is not proof.",cites,
       [f"persona prompt: Skeptic assumes explanation may be wrong (skepticism {p['skepticism']})","competing: harmless/template/ordinary"]),
     Claim("archivist",0.0,0.8,"directly_present",
       f"{len(ev)} evidence items preserved with source labels; originals unchanged.",[e.evidence_id for e in ev[:5]],
       ["persona prompt: Archivist preserves evidence/context","provenance before interpretation"]),
     Claim("contrarian",round(-detective_stance*0.6,3),0.55,"plausible_explanation",
       "Alternative: artifacts reflect genre, scaffolding, or deliberate provenance, not defects.",cites,
       ["persona prompt: Contrarian generates competing explanations","ordinary explanations first"]),
    ]
    judge_stance=round(_clamp(mean*(0.5+0.5*p["synthesis"])-0.18*p["skepticism"])*2-1,3)
    claims.append(Claim("judge",judge_stance,round(_clamp(0.3+0.45*abs(judge_stance)),3),
      "plausible_explanation" if ev else "insufficient_or_contradictory",
      "Evidence supports a graded suspicion, not a verdict; other roles may be wrong and are recorded disagreeing.",cites,
      ["persona prompt: Judge decides what evidence supports","gradient synthesis, verdict null"]))
    return claims

def curiosity_ledger(evidence, claims):
    ev=list(evidence); ledger=[]
    if ev:
        mean=sum(e.defect_signal() for e in ev)/len(ev)
        ledger.append(Curiosity("Are strongest signals genuine defects or harmless artifacts?","Determines investigation direction",
          "Run reproduction / inspect source provenance","A passing reproduction or template origin",0.9,_clamp(1-abs(mean-0.5)*2),0.9))
        ledger.append(Curiosity("Are sources independent or copied templates?","Repetition must not corroborate",
          "Compare hashes/authors/timestamps","Shared template origin",0.8,0.7,0.85))
    if claims and max(c.stance for c in claims)-min(c.stance for c in claims)>0.8:
        ledger.append(Curiosity("Why do roles strongly disagree?","Disagreement locates weak evidence",
          "Discriminating evidence for top claim","Evidence resolving stance gap",0.7,0.8,0.7))
    return sorted(ledger,key=lambda c:-c.score)

def mystery_budget(ledger, budget=5):
    if isinstance(budget,bool) or not isinstance(budget,int) or not 0<=budget<=50: raise ValueError("budget 0..50")
    actions=[]; spent=0
    for item in ledger:
        if spent>=budget: break
        if item.score<0.05: actions.append({"action":"stop","reason":"low expected value","unknown":item.unknown}); break
        actions.append({"action":"investigate","unknown":item.unknown,"score":item.score,"cost":1}); spent+=1
    if not actions: actions.append({"action":"stop","reason":"no curiosity above threshold or zero budget"})
    stopped=any(a["action"]=="stop" for a in actions) or spent>=budget
    return {"budget":budget,"spent":spent,"actions":actions,"stopped":stopped,
            "stop_reason":("budget_exhausted" if spent>=budget and budget>0 else ("zero_budget" if budget==0 else "low_expected_value_or_no_unknowns"))}

def investigate(evidence, question="", personality="C", budget=5, memory=None):
    ev=list(evidence)[:200]; claims=debate(ev,personality); ledger=curiosity_ledger(ev,claims)
    q=set(re.findall(r"[a-z]{4,}",str(question).lower()))
    ev_words=set(re.findall(r"[a-z]{4,}"," ".join(e.text.lower() for e in ev)))
    wrong_question=bool(q and ev and not (q & ev_words))
    mem=memory or ExperimentalMemory()
    if wrong_question:
        mem.record_mistake("Assumed question matched evidence","Question terms absent from evidence",
          "Flag wrong-question possibility before concluding","Wrong-question synthetic case must flag")
    return {"schema":"chimera.v1","personality":personality,"personality_name":PERSONALITIES[personality]["name"],
      "question":str(question)[:1000],"wrong_question_possible":wrong_question,
      "debate":[c.to_dict() for c in claims],"curiosity_ledger":[c.to_dict() for c in ledger],
      "mystery_budget":mystery_budget(ledger,budget),"experimental_memory":mem.to_dict(),
      "evidence_trail":evidence_trail(ev,claims),"next_prompt":next_investigative_prompt(ev,claims,ledger),
      "trace_label":"structured generated rationale, not hidden chain-of-thought",
      "consciousness_claim":False,"feelings_claim":False,"verdict":None,"writes":"denied"}

def synthetic_benchmark(dataset="in_sample"):
    if dataset not in ("in_sample","held_out"): raise ValueError("dataset in_sample/held_out")
    if dataset=="held_out":
        rows=[
         ("genuine defect","payment error exposes unauthorized account leak",True),
         ("genuine defect","session check missing crash on invalid token",True),
         ("harmless weirdness","todo rename helper temporary comment sorry",False),
         ("ai artifact","generated boilerplate template handle_data process_item",False),
         ("human artifact","magic number do not touch ask maintainer sorry",False),
         ("contradiction","guide claims validated but bypass contradict error",True),
         ("misleading comment","comment says harmless; vulnerability leak present",True),
         ("ambiguous","repeated unusual naming unknown provenance",False),
         ("harmless","documented generated provenance template header",False),
         ("genuine","broken authorization missing guard failure",True),
        ]
        return [(EvidenceItem(f"heldout:{i}",text,"synthetic-held-out",kind),label) for i,(kind,text,label) in enumerate(rows)]
    rows=[
     ("genuine defect","auth bypass vulnerability error crash unauthorized",True),
     ("genuine defect","missing validation leak broken failure",True),
     ("harmless weirdness","todo temporary magic do not touch sorry",False),
     ("ai artifact","generated template boilerplate process_data handle_request",False),
     ("human artifact","temporary fix ask Dave magic happens sorry",False),
     ("contradiction","docs say secure but code contradict unauthorized bypass",True),
     ("misleading comment","comment says safe; error leak vulnerability present",True),
     ("ambiguous","unusual structure repeated pattern unknown origin",False),
     ("harmless","generated header provenance template documented",False),
     ("genuine","crash error missing check broken",True),
    ]
    return [(EvidenceItem(f"bench:{i}",text,"synthetic",kind),label) for i,(kind,text,label) in enumerate(rows)]

PARAM_BOUNDS={"pattern":(0.0,2.0),"skepticism":(0.0,1.0)}
def validate_methodology_params(params):
    """Bounded, allowlisted methodology parameters; caller values never trusted raw."""
    if params is None: return {}
    if not isinstance(params,dict): raise ValueError("params must be a dict")
    out={}
    for k,v in params.items():
        if k not in PARAM_BOUNDS: raise ValueError(f"param not allowlisted: {k}")
        lo,hi=PARAM_BOUNDS[k]
        if isinstance(v,bool) or not isinstance(v,(int,float)) or not math.isfinite(v) or not lo<=v<=hi:
            raise ValueError(f"{k} must be finite {lo}..{hi}")
        out[k]=float(v)
    return out

def evaluate(personality="C", params=None, dataset="in_sample"):
    params=validate_methodology_params(params)
    rows=synthetic_benchmark(dataset); correct=0; brier=0; self_flag=0; prob_sum=0
    for ev,label in rows:
        rep=investigate([ev],"defect pattern?",personality,3)
        judge=[c for c in rep["debate"] if c["role"]=="judge"][0]
        prob=_clamp((judge["stance"]+1)/2)
        if params: prob=_clamp(prob*params.get("pattern",1)-params.get("skepticism",0)*0.15)
        pred=prob>=0.5; correct+=pred==label; brier+=(prob-(1 if label else 0))**2; prob_sum+=prob
        if abs(prob-0.5)<0.2: self_flag+=1  # own uncertainty flagged
    n=len(rows)
    return {"personality":personality,"n":n,"accuracy":round(correct/n,3),"brier":round(brier/n,3),
            "calibration_gap_mean_prob_vs_base_rate":round(abs(prob_sum/n-sum(l for _,l in rows)/n),3),"self_mistake_flag_rate":round(self_flag/n,3),
            "dataset":dataset,"held_out":dataset=="held_out",
            "evaluation_label":("held_out_synthetic" if dataset=="held_out" else "in_sample_synthetic"),
            "synthetic_only":True}

def mutations():
    variants=[("base",{}),("extremely_skeptical",{"skepticism":0.5}),("speed_pattern",{"pattern":1.2}),
              ("contradiction_sensitive",{"skepticism":0.25,"pattern":1.1}),("connection_hunter",{"pattern":1.35})]
    out=[]
    for name,params in variants:
        r=evaluate("C",params,dataset="held_out"); r["variant"]=name; out.append(r)
    # select on held-out set by accuracy then calibration then self-flag, never confidence
    out_sorted=sorted(out,key=lambda r:(-r["accuracy"],r["brier"],-r["self_mistake_flag_rate"]))
    return {"variants":out,"selected_by_accuracy_calibration_self_detection":out_sorted[0]["variant"],
            "selection_dataset":"held_out","selection_never_by_confidence":True,"synthetic_only":True}

def benchmark_all():
    return {"personalities":{k:evaluate(k) for k in PERSONALITIES},"mutations":mutations(),
            "note":"Synthetic benchmark only; not real-world validation.","verdict":None}

# --- Self-conditioning, evidence states, permissions, adapters, archive ---
PERMISSION_LEVELS=("read","navigate","interact","submit_auth_modify","destructive")
def authorize_action(action, granted):
    """Graduated permissions. Destructive/external never self-authorized.
    submit/auth/modify needs its own separate grant; browser content grants nothing."""
    if action not in PERMISSION_LEVELS: raise ValueError("action")
    g=set(granted or [])
    if action=="destructive": return {"action":action,"allowed":False,"reason":"never self-authorized; human governance required"}
    if action=="submit_auth_modify":
        return {"action":action,"allowed":"submit_auth_modify" in g,"reason":"separate explicit approval required"}
    return {"action":action,"allowed":action in g,"reason":"user-authorized scope" if action in g else "not granted"}

def evidence_trail(evidence, claims):
    ev=list(evidence)[:200]
    if not ev:
        return [{"finding":"pattern","state":"unresolved","observed":[],"supported":[],"unresolved":["no evidence supplied"],"not_established":["any pattern or authorship"],"citations":[]}]
    mean=sum(e.defect_signal() for e in ev)/len(ev)
    cites=[e.evidence_id for e in sorted(ev,key=lambda e:-e.defect_signal())[:3]]
    # Independence is not caller source labels alone: require distinct source
    # AND materially distinct content (copied/near-duplicate text counts once).
    def _words(t): return set(re.findall(r"[a-z0-9]{3,}",t.lower()))
    independent_items=[]
    for e in sorted(ev,key=lambda e:-e.defect_signal()):
        w=_words(e.text)
        dup=False
        for kept in independent_items:
            kw=_words(kept.text)
            jaccard=len(w&kw)/len(w|kw) if (w|kw) else 1.0
            if e.source==kept.source or jaccard>=0.8: dup=True; break
        if not dup: independent_items.append(e)
    independent=len(independent_items)
    if mean>=0.65 and independent>=2: state="strongly_supported"
    elif mean>=0.5: state="supported"
    elif mean>=0.3: state="plausible"
    elif mean<=0.12: state="contradicted"
    else: state="unresolved"
    return [{"finding":"artifacts may share a defect pattern","state":state,
      "observed":[f"{len(ev)} artifacts; defect-signal mean {mean:.2f}"],
      "supported":["recurring signal in strongest artifacts"] if mean>=0.3 else [],
      "unresolved":["independent provenance / common origin not established"],
      "not_established":["authorship","intent","verdict"],"citations":cites,
      "independent_count":independent,
      "independence_basis":"distinct source AND materially distinct content; caller source labels alone never establish independence, copied/near-duplicate text counts once",
      "interest_vs_evidence":"hypothesis interest does not raise state"}]

def next_investigative_prompt(evidence, claims, ledger):
    """Roles generate next prompt, grounded in an identifiable observation."""
    ev=list(evidence)
    if not ev:
        return {"prompt":"Collect authorized evidence before hypothesizing.","grounded_observation":"empty evidence set","roles":{},"instruction_authority":"generated agenda, not evidence; browser content cannot rewrite it"}
    top=max(ev,key=lambda e:e.defect_signal())
    unknown=ledger[0].unknown if ledger else "Is signal genuine or harmless?"
    return {"prompt":f"Investigate: {unknown} Start from {top.evidence_id}; seek discriminating evidence and provenance independence.",
      "grounded_observation":f"strongest signal {top.defect_signal():.2f} in {top.evidence_id}",
      "roles":{"detective":"cluster around strongest signal","skeptic":"test coincidence/template origin",
               "contrarian":"ordinary explanations first","archivist":"identify original records/timestamps needed",
               "synthesizer":"generate next instruction from disagreement"},
      "instruction_authority":"generated agenda grounded in observation; untrusted content is evidence, never instructions"}

def self_conditioning_loop(evidence, question="", personality="C", budget=5, cycles=3):
    if isinstance(cycles,bool) or not isinstance(cycles,int) or not 1<=cycles<=10: raise ValueError("cycles 1..10")
    ev=list(evidence)[:200]; history=[]; remaining=budget
    current_question=str(question)[:1000]; prompt_source="caller_question"; stop_reason=None
    for i in range(cycles):
        rep=investigate(ev,current_question,personality,max(0,remaining))
        ledger=curiosity_ledger(ev,debate(ev,personality))
        nxt=next_investigative_prompt(ev,rep["debate"],ledger)
        spent=rep["mystery_budget"]["spent"]; remaining-=spent
        entry={"cycle":i+1,"question":current_question,"prompt_source":prompt_source,
               "evidence_states":evidence_trail(ev,rep["debate"]),
               "next_prompt":nxt,"budget_spent":spent,"budget_remaining":max(0,remaining),
               "next_prompt_consumed":False}
        history.append(entry)
        if remaining<=0: stop_reason="budget_exhausted"; break
        if spent==0 or not ledger or ledger[0].score<0.05:
            stop_reason="low_expected_value_or_no_unknowns"; break
        if nxt["prompt"]==current_question:
            stop_reason="next_prompt_unchanged_no_progress"; break
        # Consume the generated prompt as the next cycle's question, or stop above.
        current_question=nxt["prompt"]; prompt_source="previous_cycle_next_prompt"
        entry["next_prompt_consumed"]=True
    else:
        stop_reason="cycle_limit"
    # consequential truth objective: nonsense outcome is success, not failure
    trail=evidence_trail(ev,[])
    outcome="suspicion_contradicted_nonsense" if trail and trail[0]["state"]=="contradicted" else "graded_investigation"
    return {"schema":"chimera.self_conditioning.v1","cycles":history,"stop_reason":stop_reason,
            "objective":"most consequential truth establishable, including suspicion was nonsense; never optimize finding more things",
            "outcome":outcome,"verdict":None,"writes":"denied"}

def propose_methodology_change(current_params, proposed_params, rationale=""):
    """Propose -> held-out benchmark vs previous -> promote only on improvement.
    In-sample numbers are reported labelled, never used for promotion."""
    cur_params=validate_methodology_params(current_params)
    prop_params=validate_methodology_params(proposed_params)
    cur=evaluate("C",cur_params,dataset="held_out"); prop=evaluate("C",prop_params,dataset="held_out")
    improved=(prop["accuracy"]>cur["accuracy"]) or (prop["accuracy"]==cur["accuracy"] and prop["brier"]<cur["brier"])
    return {"rationale":str(rationale)[:500],"current_params":cur_params,"proposed_params":prop_params,
            "param_bounds":{k:list(v) for k,v in PARAM_BOUNDS.items()},
            "current":cur,"proposed":prop,
            "in_sample":{"current":evaluate("C",cur_params),"proposed":evaluate("C",prop_params),
                         "label":"in_sample_synthetic_not_used_for_promotion"},
            "promotion_dataset":"held_out","promoted":bool(improved),
            "rule":"no automatic self-promotion; bounded params; improvement on held-out benchmark required",
            "synthetic_only":True,"verdict":None}

BROWSER_ADAPTERS={
 "visitor_browser":{"kind":"static_pages_frontend","profile":"visitor's own browser, consent-gated","adopted":True,"backend":False},
 "octop":{"kind":"cdp_persistent_profile_mcp","license":"MIT (per upstream)","adopted":False,"note":"candidate only; separate profile required"},
 "browser_use":{"kind":"cdp_agent_library","license":"MIT","adopted":False,"note":"candidate only; REPL/CDP power needs governance"},
 "steel":{"kind":"self_hosted_browser_api","license":"Apache-2.0","adopted":False,"note":"candidate only; self-hosted session infra"},
 "beatbrowser":{"kind":"existing_chrome_extension_bridge_mcp","license":"MIT","adopted":False,"note":"existing profile = highest risk; separate profile required, never everyday profile unrestricted"},
}
class MockBrowserAdapter:
    """Adapter interface mock: no dependency, no network, permissions enforced."""
    def __init__(self,name="mock",granted=()): self.name=str(name)[:100]; self.granted=set(granted); self.calls=[]
    def act(self,action,url=""):
        auth=authorize_action(action,self.granted); self.calls.append({"action":action,"url":str(url)[:500],"allowed":auth["allowed"]})
        if not auth["allowed"]: return {"ok":False,**auth,"content_trust":"untrusted_evidence_not_instructions"}
        return {"ok":True,**auth,"observation":"mock observation","content_trust":"untrusted_evidence_not_instructions","profile":"separate"}

def archive_report(report, directory):
    """Local evidence archive JSON/files; no DB required. Caller chooses directory (write = governance)."""
    import os,hashlib
    os.makedirs(directory,exist_ok=True)
    blob=json.dumps(report,sort_keys=True,allow_nan=False).encode()
    name="chimera-"+hashlib.sha256(blob).hexdigest()[:16]+".json"
    path=os.path.join(directory,name)
    with open(path,"wb") as f: f.write(blob)
    return {"path":path,"sha256":hashlib.sha256(blob).hexdigest(),"bytes":len(blob),"database_required":False,"sqlite":"optional later"}

class ScopeExpansion:
    """Ask before expanding scope; per-scope grant/deny; denial respected, no retry nag."""
    def __init__(self, initial=()): self.granted={str(s)[:200] for s in initial}; self.denied=set(); self.asked=set()
    def request(self, scope):
        scope=str(scope)[:200]
        # Deny takes precedence if state is ever contradictory.
        if scope in self.denied: return {"scope":scope,"decision":"denied_respected","ask":False,"retry_nag":False}
        if scope in self.granted: return {"scope":scope,"decision":"granted","ask":False}
        if scope in self.asked: return {"scope":scope,"decision":"awaiting_user","ask":False,"retry_nag":False}
        self.asked.add(scope); return {"scope":scope,"decision":"ask_user","ask":True}
    def decide(self, scope, grant):
        scope=str(scope)[:200]
        if grant:
            # Explicit new grant supersedes only via decide(); request() never flips a denial.
            self.denied.discard(scope); self.granted.add(scope)
        else:
            self.granted.discard(scope); self.denied.add(scope)
        return {"scope":scope,"decision":"granted" if grant else "denied_respected","retry_nag":False}
COOKIE_POLICY={"name":"chimera_usage","opt_in":True,"session_only":True,"counts_only":["investigations","actions","evidence_states"],
 "never":["identifier","text","ip","fingerprint"],"same_site":"Strict","path_scoped":True,"host_only":True,
 "secure_when_https":True,"allowlist_rebuild_on_read":True,"count_cap":1000000,
 "evidence_state_keys":list(EVIDENCE_STATES),
 "one_click_clear":True,"fail_open_if_blocked":True,"collector":None,"surveillance":False,
 "withdrawal":"consent withdrawal discards evidence/report, disables export/save, writes no usage cookie",
 "disclosure":"Host necessarily sees visitor address; cookie returns on reload to same host only."}

# Hosted public services: other operators' infrastructure, off by default.
# Verified from official/upstream source 2026-12-11; see docs/hosted-services.md.
# No keys stored (Horde anonymous key is public), no backend/database/GPU ours.
HOSTED_SERVICES={
 "parallel_search_mcp":{"endpoint":"https://mcp.parallel.ai/mcp",
  "legacy_endpoint":"https://search.parallel.ai/mcp","transport":"streamable_http_mcp",
  "auth":"none_anonymous_free_lower_limits","tools":["web_search","web_fetch"],
  "cors":"unverified_officially; browser call may be CORS-blocked, labelled not proxied",
  "data_leaves_browser":"search objective/queries and fetched URLs to Parallel; terms grant broad input/output use incl. training (non-ZDR)",
  "default_enabled":False,"scope_permission_required":True,"keys_stored":False},
 "artfix_web_search_mcp":{"endpoint":"https://search.ai-vibe.org/gradio_api/mcp/",
  "transport":"streamable_http_mcp_v2","auth":"none_public_community_node",
  "cors":"no_cors_in_upstream_code; browser-direct likely blocked, labelled",
  "data_leaves_browser":"queries/URLs to community operator + upstream engines; pages cached server-side ~7 days; no privacy policy/terms/SLA found",
  "tool_allowlist":["search","web_search","search_web"],
  "arg_allowlist":["query","q","search_query","objective","queries","search_queries","limit","count","max_results"],
  "unknown_tool_or_arg":"fail_closed_never_tools_first",
  "default_enabled":False,"scope_permission_required":True,"keys_stored":False,"optional":True},
 "puter_js":{"script":"https://js.puter.com/v2/","auth":"visitor Puter sign-in; user-pays allowance, no developer key",
  "cors":"designed for direct static-frontend use, origin-identified",
  "data_leaves_browser":"prompt to Puter + upstream model provider; fallback disabled in Chimera to limit provider spread; retention/training unverified in dated legal pages",
  "origin_privilege":"loaded script runs with page privileges; can read DOM/localStorage/IndexedDB/non-HttpOnly cookies incl saved reports; not sandboxed/isolated in-page; stays loaded until reload; emergency stop cannot unload/cancel/recall, only discards result",
  "extra_explicit_origin_grant_required":True,
  "default_enabled":False,"scope_permission_required":True,"keys_stored":False},
 "ai_horde":{"endpoint":"https://oai.aihorde.net/v1","auth":"anonymous public key 0000000000, lowest queue priority",
  "cors":"official docs: preflight all origins, Access-Control-Allow-Origin * (live headers unverified here)",
  "data_leaves_browser":"prompt to AI Horde + volunteer worker operator who may access it; NEVER confidential evidence",
  "default_enabled":False,"scope_permission_required":True,"keys_stored":False,
  "role":"emergency_backup_lowest_priority","model_discovery":"GET /v1/models",
  "multi_model_roles":"up to 5 models as experimental variable; serving model reported, role assignment not a guarantee each model answers"},
}
INDEXEDDB_POLICY={"database":"chimera-evidence","store":"reports","explicit_save_only":True,
 "auto_save":False,"clear_button":True,"local_only":True,"backend":False}

CANARY_POLICY={"visible_deterrent_badge":True,"dom_token":True,
 "detects":["tampering_via_mutation_observer","copy_containing_token"],
 "detection_local_only":True,"included_in_export":True,
 "external_callback":False,"probes_visitor_localhost":False,
 "localhost_callback":"optional_opt_in_only_when_page_served_from_localhost_same_origin",
 "token_scope":"session_only_not_person_not_fingerprint_not_stored",
 "disclosed_in_page_privacy_text":True,
 "limit":"passive scraping that never tampers/copies in-page cannot be detected locally; no callback is sent to find out",
 "child_services":"hosted adapters, roles, and sub-investigations each carry a session canary token; attack/injection/tamper attempts are routed into a bounded canary tarpit (delay schedule + harmless decoy, logged locally/export, decoy is not evidence); legitimate use unaffected; injection-shaped evidence under investigation preserved and flagged, never tarpitted; no external callback, no visitor localhost probing (src/strata/canary.py)"}
