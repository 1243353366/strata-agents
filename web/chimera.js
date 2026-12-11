"use strict";
const $=id=>document.getElementById(id);
const P={A:{name:"Pattern Hunter",pattern:.9,skepticism:.35,synthesis:.5},B:{name:"Skeptic",pattern:.45,skepticism:.95,synthesis:.45},C:{name:"Synthesizer",pattern:.65,skepticism:.65,synthesis:.95}};
const DEFECT=["error","bug","fail","crash","vulnerab","bypass","leak","broken","contradict","missing","unauthorized"];
const HARMLESS=["todo","temporary","magic","sorry","do not touch","generated","template","boilerplate"];
let last=null,activeCtl=null,running=false;
function discardOnWithdrawal(){
 // Withdrawal discards evidence/report, disables export/save, writes no cookie.
 last=null;if(activeCtl)activeCtl.abort();
 $("out").textContent="";$("dashboard").textContent="";
 $("export").disabled=true;$("save").disabled=true;
}
$("consent").addEventListener("change",e=>{
 if(!e.target.checked)discardOnWithdrawal();
 $("run").disabled=!e.target.checked||running;
 $("status").textContent=e.target.checked?"Permission granted. No fetch yet.":"Permission withdrawn; fetch aborted, evidence discarded, export disabled, no usage cookie written.";
});
function signal(t){t=t.toLowerCase();let d=DEFECT.filter(k=>t.includes(k)).length,h=HARMLESS.filter(k=>t.includes(k)).length;return Math.max(0,Math.min(1,.15+.22*d-.12*h));}
function debate(ev,personality){
 if(!ev.length)return[{role:"judge",stance:0,confidence:.2,label:"insufficient_or_contradictory",claim:"No evidence supplied; investigation cannot establish a pattern.",citations:[],rationale:["empty evidence set"]}];
 const p=P[personality],mean=ev.reduce((a,e)=>a+signal(e.text),0)/ev.length;
 const top=[...ev].sort((a,b)=>signal(b.text)-signal(a.text)).slice(0,3),cites=top.map(e=>e.id);
 const ds=Math.max(0,Math.min(1,mean*p.pattern+.25))*2-1;
 const mk=(role,stance,confidence,label,claim,rationale)=>({role,stance:+stance.toFixed(3),confidence:+confidence.toFixed(3),label,claim,citations:cites,rationale});
 return [mk("detective",ds,.35+.5*mean,"plausible_explanation",`Pattern signal mean ${mean.toFixed(2)} across ${ev.length} artifacts.`,["persona prompt: Detective finds connections"]),
 mk("skeptic",ds*(1-p.skepticism),.4+.4*p.skepticism,"plausible_explanation","Connection may be coincidence/template/harmless; signal is not proof.",["persona prompt: Skeptic assumes wrong"]),
 mk("archivist",0,.8,"directly_present",`${ev.length} evidence items preserved; originals unchanged.`,["persona prompt: Archivist preserves provenance"]),
 mk("contrarian",-ds*.6,.55,"plausible_explanation","Alternative: genre/scaffolding/deliberate provenance, not defects.",["persona prompt: Contrarian competing explanations"]),
 mk("judge",Math.max(0,Math.min(1,mean*(.5+.5*p.synthesis)-.18*p.skepticism))*2-1,.55,"plausible_explanation","Graded suspicion, not a verdict; roles may be wrong.",["persona prompt: Judge evidence supports"])];
}
async function fetchJson(url){
 const ctl=new AbortController();activeCtl=ctl;const timer=setTimeout(()=>ctl.abort(),15000);
 try{const r=await fetch(url,{signal:ctl.signal,headers:{Accept:"application/vnd.github+json"}});
  if(r.status===403||r.status===429)throw new Error("rate-limited: partial, stop");
  if(!r.ok)throw new Error("GitHub API "+r.status);
  const text=await r.text(); if(text.length>2000000)throw new Error("response too large");
  return JSON.parse(text);}finally{clearTimeout(timer);if(activeCtl===ctl)activeCtl=null;}
}
$("run").addEventListener("click",async()=>{
 if(running)return;
 if(!$("consent").checked||!$("perm-read").checked){$("status").textContent="Consent + read permission required first.";return;}
 const budget=Math.max(0,Math.min(10,Number($("budget").value)||0));
 const raw=$("target").value.trim().replace(/^https:\/\/github\.com\//,"").replace(/\/$/,"");
 if(!/^[A-Za-z0-9_.-]+(\/[A-Za-z0-9_.-]+)?$/.test(raw)||raw.includes("..")){$("status").textContent="Enter username or owner/repo.";return;}
 const needed=raw.includes("/")?2:1;
 if(budget<needed){$("status").textContent=`Mystery budget ${budget} cannot pay fetch cost ${needed}; no fetch made.`;return;}
 if(requestScope(raw)!=="granted"){$("status").textContent="Scope expansion denied/awaiting; respected, no fetch, no nag.";return;}
 running=true;$("run").disabled=true;$("thinking").hidden=false;
 $("status").textContent="Investigating within mystery budget…";let ev=[],partial=false,spent=0;
 try{
  // Budget pays for attempts, including failed/private/rate-limited fetches.
  if(raw.includes("/")){
   spent++;const repo=await fetchJson(`https://api.github.com/repos/${raw.split("/").map(encodeURIComponent).join("/")}`);
   if(repo.private)throw new Error("private excluded");
   ev.push({id:`repo:${repo.full_name}`,text:`${repo.name} ${repo.description||""} ${repo.language||""}`.slice(0,2000)});
   spent++;const commits=await fetchJson(`https://api.github.com/repos/${raw.split("/").map(encodeURIComponent).join("/")}/commits?per_page=30`);
   commits.slice(0,30).forEach((c,i)=>ev.push({id:`commit:${i}`,text:String(c.commit?.message||"").slice(0,500)}));
  }else{
   spent++;const repos=await fetchJson(`https://api.github.com/users/${encodeURIComponent(raw)}/repos?per_page=30`);
   repos.filter(r=>!r.private).slice(0,30).forEach(r=>ev.push({id:`repo:${r.full_name}`,text:`${r.name} ${r.description||""} ${r.language||""}`.slice(0,2000)}));
  }
 }catch(e){partial=true;if($("consent").checked)$("status").textContent="Partial: "+e.message;}
 running=false;$("thinking").hidden=true;$("run").disabled=!$("consent").checked;
 if(!$("consent").checked){discardOnWithdrawal();$("status").textContent="Permission withdrawn; evidence discarded, no export, no usage cookie written.";return;}
 const mean=ev.length?ev.reduce((a,e)=>a+signal(e.text),0)/ev.length:0;
 const state=!ev.length?"unresolved":mean>=.5?"supported":mean>=.3?"plausible":mean<=.12?"contradicted":"unresolved";
 last={schema:"chimera.v2",personality:$("personality").value,partial,evidence_count:ev.length,evidence:ev,
  debate:debate(ev,$("personality").value),
  evidence_trail:[{finding:"artifacts may share a defect pattern",state,observed:ev.length?[`signal mean ${mean.toFixed(2)}`]:[],unresolved:["independent provenance"],not_established:["authorship","intent","verdict"]}],
  next_prompt:{prompt:ev.length?"Seek discriminating evidence + provenance independence for strongest signal.":"Collect authorized evidence first.",grounded_observation:ev.length?`mean ${mean.toFixed(2)}`:"empty evidence"},
  permissions:{read:$("perm-read").checked,navigate:$("perm-navigate").checked,interact:$("perm-interact").checked,submit_auth_modify:$("perm-submit").checked,destructive:"never self-authorized"},
  curiosity_ledger:curiosityLedger(ev,mean),
  mystery_budget:{budget,spent,stopped:spent>=budget||partial,stop_reason:partial?"partial_error":spent>=budget?"budget_exhausted":"fetch_complete"},
  storage:"visitor browser only; no backend; local JSON export / optional browser storage on explicit save",
  trace_label:"structured generated rationale, not hidden chain-of-thought",
  consciousness_claim:false,feelings_claim:false,verdict:null,writes:"denied"};
 renderDashboard(last);usageCookie({actions:spent,state});
 $("out").textContent=JSON.stringify(last,null,2);$("export").disabled=false;$("save").disabled=false;
 if(!partial)$("status").textContent="Done. Verdict null.";
});
function curiosityLedger(ev,mean){
 if(!ev.length)return[];
 const clamp=x=>Math.max(0,Math.min(1,x));
 const mk=(unknown,why,resolve,disprove,I,U,R)=>({unknown,why,resolve,disprove,
  importance:I,uncertainty:+U.toFixed(6),usefulness:R,score_C_IxUxR:+(I*U*R).toFixed(6)});
 return [
  mk("Are strongest signals genuine defects or harmless artifacts?","Determines investigation direction",
     "Run reproduction / inspect source provenance","A passing reproduction or template origin",
     0.9,clamp(1-Math.abs(mean-0.5)*2),0.9),
  mk("Are sources independent or copied templates?","Repetition must not corroborate",
     "Compare hashes/authors/timestamps","Shared template origin",0.8,0.7,0.85),
 ].sort((a,b)=>b.score_C_IxUxR-a.score_C_IxUxR);
}
function renderDashboard(r){
 const d=$("dashboard");d.textContent="";
 const h=document.createElement("h2");h.textContent="Dashboard / evidence viewer";d.append(h);
 const p=document.createElement("p");p.textContent=`State: ${r.evidence_trail[0].state} · evidence ${r.evidence_count} · budget spent ${r.mystery_budget.spent}/${r.mystery_budget.budget} · next: ${r.next_prompt.prompt}`;d.append(p);
 const ul=document.createElement("ul");
 r.debate.forEach(c=>{const li=document.createElement("li");li.textContent=`${c.role} stance ${c.stance} confidence ${c.confidence} [${c.label}] ${c.claim}`;ul.append(li);});
 r.evidence.forEach(e=>{const li=document.createElement("li");li.textContent=`${e.id}: ${e.text.slice(0,200)}`;ul.append(li);});
 d.append(ul);
}
$("save").addEventListener("click",()=>{if(last&&$("consent").checked){localStorage.setItem("chimera-last-report",JSON.stringify(last));$("status").textContent="Saved to this browser only (localStorage). Clear anytime.";}});
$("clear").addEventListener("click",()=>{localStorage.removeItem("chimera-last-report");$("status").textContent="Browser storage cleared.";});
$("export").addEventListener("click",()=>{
 if(!last||!$("consent").checked)return;
 const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([JSON.stringify(last,null,2)],{type:"application/json"}));
 a.download="chimera-report.json";a.click();URL.revokeObjectURL(a.href);
});

// Scope expansion: ask per new scope, denial respected no nag
const scopeState={granted:new Set(),denied:new Set(),asked:new Set()};
function requestScope(scope){
 // Deny takes precedence over any contradictory granted state.
 if(scopeState.denied.has(scope))return"denied_respected";
 if(scopeState.granted.has(scope))return"granted";
 if(scopeState.asked.has(scope))return"denied_or_awaiting_no_nag";
 scopeState.asked.add(scope);
 const ok=window.confirm(`Chimera asks to expand scope to: ${scope}. Grant? Denial is respected, no retry nag.`);
 if(ok){scopeState.denied.delete(scope);scopeState.granted.add(scope);}
 else{scopeState.granted.delete(scope);scopeState.denied.add(scope);}
 return ok?"granted":"denied_respected";
}
// Ethical cookie: opt-in, counts only, no id/text/IP/fingerprint, SameSite=Strict
// path-scoped host-only, Secure on https, fail-open. Stored value is never
// trusted: it is rebuilt from an allowlist with capped integer counts.
const COOKIE_COUNT_CAP=1000000;
const COOKIE_STATES=["observed","strongly_supported","supported","plausible","unresolved","contradicted"];
function cappedCount(v){return Number.isFinite(v)?Math.max(0,Math.min(COOKIE_COUNT_CAP,Math.floor(v))):0;}
function rebuildCookieCounts(raw){
 const counts={investigations:0,actions:0,evidence_states:{}};
 if(!raw||typeof raw!=="object"||Array.isArray(raw))return counts;
 counts.investigations=cappedCount(raw.investigations);
 counts.actions=cappedCount(raw.actions);
 const states=(raw.evidence_states&&typeof raw.evidence_states==="object"&&!Array.isArray(raw.evidence_states))?raw.evidence_states:{};
 for(const st of COOKIE_STATES){const n=cappedCount(states[st]);if(n>0)counts.evidence_states[st]=n;}
 return counts;
}
function cookieAttrs(){return `SameSite=Strict; path=${location.pathname}`+(location.protocol==="https:"?"; Secure":"");}
function usageCookie(increment){
 try{
  if(!$("cookie-optin").checked||!$("consent").checked)return null;
  let counts=rebuildCookieCounts(null);
  const m=document.cookie.match(/(?:^|; )chimera_usage=([^;]*)/);
  if(m){try{counts=rebuildCookieCounts(JSON.parse(decodeURIComponent(m[1])));}catch(e){counts=rebuildCookieCounts(null);}}
  if(increment){
   counts.investigations=cappedCount(counts.investigations+1);
   counts.actions=cappedCount(counts.actions+cappedCount(increment.actions));
   if(COOKIE_STATES.includes(increment.state))
    counts.evidence_states[increment.state]=cappedCount((counts.evidence_states[increment.state]||0)+1);
  }
  const v=encodeURIComponent(JSON.stringify(counts));
  document.cookie=`chimera_usage=${v}; ${cookieAttrs()}`;
  // read-back verify, fail open if blocked
  if(!document.cookie.includes("chimera_usage="))return null;
  return counts;
 }catch(e){return null;}
}
$("cookie-clear").addEventListener("click",()=>{document.cookie=`chimera_usage=; Max-Age=0; ${cookieAttrs()}`;$("status").textContent="Usage cookie cleared.";});
