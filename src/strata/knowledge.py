"""Layers 1-2 ingestion+knowledge: offline snapshot retrieval.
Evidence kept separate from interpretations. Optional lacuna import, no hard dep.
Snapshot is untrusted: caps are checked before reading, values are cleaned to
bounded depth/size, and agents receive copies (cooperative contracts, not a
sandbox against malicious in-process code)."""
from __future__ import annotations
import copy, hashlib, json, math, re
from collections import Counter
from pathlib import Path
from .contracts import Evidence, ContractError

MAX_SNAPSHOT_BYTES=10*1024*1024; MAX_REPOS=1000; MAX_DEPTH=8
try:
    import lacuna as _lacuna  # optional
    LACUNA_AVAILABLE=True
except Exception:
    _lacuna=None; LACUNA_AVAILABLE=False

def _clean(v, depth=0):
    """Bounded deep copy: depth/list/dict/string caps, non-finite -> None."""
    if depth>MAX_DEPTH: return None
    if isinstance(v,str): return v[:4000]
    if isinstance(v,bool) or v is None: return v
    if isinstance(v,int): return v if abs(v)<=10**15 else str(v)[:64]
    if isinstance(v,float): return v if math.isfinite(v) else None
    if isinstance(v,list): return [_clean(x,depth+1) for x in v[:100]]
    if isinstance(v,dict):
        return {str(k)[:200]:_clean(val,depth+1) for k,val in list(v.items())[:100]}
    return str(v)[:500]

def _repos_from(raw):
    # Iterative unwrap with depth bound (no recursion on adversarial nesting).
    for _ in range(5):
        if isinstance(raw,list): return raw
        if not isinstance(raw,dict): return []
        found=None
        for k in ("repos","repositories","items"):
            if isinstance(raw.get(k),list): found=raw[k]; break
        if found is not None: return found
        raw=raw.get("snapshot")
    return []

def _is_private(r):
    return bool(r.get("private")) or str(r.get("visibility","")).strip().lower()=="private"

def _prepare(repos):
    # Count private/truncated over the whole list, but only _clean the
    # MAX_REPOS repos actually kept: a within-byte-cap snapshot can hold
    # millions of tiny repos, and cleaning all of them before slicing was
    # measured at ~4s for 3M entries to keep 1000. Outputs are unchanged.
    kept=[]; private=0; public=0
    if not isinstance(repos,list): return kept,private,False
    for r in repos:
        if not isinstance(r,dict): continue
        if _is_private(r): private+=1; continue
        public+=1
        if len(kept)<MAX_REPOS: kept.append(_clean(r))
    return kept,private,public>MAX_REPOS

class Snapshot:
    def __init__(self, repos, source_name, sha256, truncated=False, private_excluded=0):
        # Defensive copy: caller/agent mutation cannot corrupt other layers.
        self.repos=copy.deepcopy(repos); self.source_name=str(source_name)[:200]
        self.sha256=sha256; self.truncated=bool(truncated)
        self.private_excluded=int(private_excluded)
    def view(self):
        """Independent copy for one agent (cooperative contract, not sandbox)."""
        return Snapshot(self.repos,self.source_name,self.sha256,
                        self.truncated,self.private_excluded)
    def inventory_evidence(self):
        """Real evidence record backing every 'snapshot:inventory' citation."""
        names=[str(r.get("full_name") or r.get("name") or "unknown")[:100]
               for r in self.repos[:20]]
        excerpt=(f"inventory: {len(self.repos)} public repo(s), "
                 f"{self.private_excluded} private excluded, truncated={self.truncated}, "
                 f"sha256={self.sha256}, repos[:20]={names}")
        return Evidence("snapshot:inventory",f"snapshot:{self.source_name}#inventory",
                        excerpt[:2000],"snapshot-inventory")
    @classmethod
    def load(cls, path):
        p=Path(path)
        try: size=p.stat().st_size
        except FileNotFoundError: raise
        except OSError as e: raise ContractError(f"snapshot unreadable: {type(e).__name__}")
        if size>MAX_SNAPSHOT_BYTES: raise ContractError("snapshot exceeds 10 MiB cap")
        # Stream with cap+1 so a growing file cannot bypass the stat check.
        chunks=[]; total=0
        with p.open("rb") as fh:
            while True:
                chunk=fh.read(65536)
                if not chunk: break
                total+=len(chunk)
                if total>MAX_SNAPSHOT_BYTES: raise ContractError("snapshot exceeds 10 MiB cap")
                chunks.append(chunk)
        data=b"".join(chunks)
        def _reject_const(x): raise ValueError(f"non-finite constant {x}")
        try: raw=json.loads(data,parse_constant=_reject_const)
        except RecursionError:
            raise ContractError("snapshot nesting too deep")
        except Exception as e: raise ContractError(f"snapshot is not valid JSON: {type(e).__name__}")
        kept,private,truncated=_prepare(_repos_from(raw))
        return cls(kept,p.name,hashlib.sha256(data).hexdigest(),truncated,private)
    @classmethod
    def from_repos(cls, repos, name="synthetic"):
        kept,private,truncated=_prepare(repos)
        try: blob=json.dumps(kept,sort_keys=True,default=str,allow_nan=False).encode()
        except (RecursionError,ValueError) as e:
            raise ContractError(f"snapshot not serializable: {type(e).__name__}")
        return cls(kept,name,hashlib.sha256(blob).hexdigest(),truncated,private)
    def search(self, question, limit=20):
        """Keyword retrieval over name/description/language/topics. Deterministic.
        Evidence IDs are unique even when repo names repeat."""
        # Multiplicity preserved exactly (a repeated term still weights
        # more), but each distinct term scans the haystack only once:
        # a 4000-char question repeating one word was ~0.93s at 1000 repos.
        terms=Counter(t for t in re.findall(r"[a-z0-9]+",str(question).lower()) if len(t)>2)
        scored=[]
        for i,r in enumerate(self.repos):
            hay=" ".join(str(r.get(k,"")) for k in ("name","full_name","description","language")).lower()
            topics=r.get("topics")
            if isinstance(topics,list):
                hay+=" "+" ".join(t for t in topics if isinstance(t,str)).lower()
            score=sum(hay.count(t)*n for t,n in terms.items())
            scored.append((-score,i,r))
        scored.sort(key=lambda x:(x[0],x[1]))
        chosen=[r for s,_,r in scored if s<0][:limit] or [r for _,_,r in scored[:min(limit,len(scored))]]
        ev=[]; seen={}
        for r in chosen:
            name=str(r.get("full_name") or r.get("name") or "unknown")[:200]
            seen[name]=seen.get(name,0)+1
            suffix="" if seen[name]==1 else f"#{seen[name]}"
            desc=str(r.get("description") or "")[:500]
            ev.append(Evidence(f"repo:{name}{suffix}",f"snapshot:{self.source_name}#{name}{suffix}",
                               desc or f"(no description) language={r.get('language')}"))
        return ev
