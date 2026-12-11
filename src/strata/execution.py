"""Layer 5 execution: read-only tools, bounded paths. No shell in MVP.
Test-runner subprocess deliberately excluded: arbitrary code exec is a
governance decision for a later milestone, not an MVP default.
Caps are enforced before/streaming during reads, not after loading a file.
These tools are unit-tested but not invoked by the investigation plan, which
is supplied no filesystem scope (see README)."""
from __future__ import annotations
import itertools
from pathlib import Path
from .contracts import ContractError
MAX_READ=1_000_000; MAX_LIST=500
class ReadOnlyTools:
    def __init__(self, root):
        if not isinstance(root,(str,Path)) or not str(root):
            raise ContractError("root path required")
        self.root=Path(root).resolve()
        if not self.root.is_dir(): raise ContractError("root is not a directory")
    def _target(self, rel):
        if not isinstance(rel,str) or not rel: raise ContractError("path required")
        target=(self.root/rel).resolve()
        if self.root not in target.parents and target!=self.root:
            raise ContractError("path traversal denied")
        return target
    def read_file(self, rel):
        target=self._target(rel)
        if not target.is_file(): raise ContractError("not a file")
        # Stream at most MAX_READ bytes; never load an unbounded file first.
        with target.open("rb") as fh: data=fh.read(MAX_READ)
        return data.decode("utf-8",errors="replace")
    def list_files(self, rel="."):
        target=self._target(rel)
        if not target.is_dir(): raise ContractError("not a directory")
        # islice bounds enumeration of huge directories before sorting.
        names=[p.name for p in itertools.islice(target.iterdir(),MAX_LIST)]
        return sorted(names)
