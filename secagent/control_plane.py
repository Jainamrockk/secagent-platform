"""The control plane (requirement PLT + GOV).

Everything that decides what an agent may do, and what blocks a release, is here
and enforced in code — never in a model prompt, which can be talked around.

  authorize()  - refuse any target outside authorized_hosts (scope in code)
  Gate         - decide which findings block a release
  AuditLog     - append-only, hash-chained record of every action (tamper-evident)
  killswitch() - a STOP file halts all agents before they touch a target
"""
import hashlib
import json
import threading
import time
from urllib.parse import urlparse

from .core import LEVELS, ScopeError


def authorize(cfg):
    """Raise ScopeError unless every network target is an explicitly authorized host."""
    allowed = set(cfg.get("authorized_hosts", []))
    targets = list(cfg.get("urls", []))
    app = cfg.get("ai_app") or {}
    if app.get("target"):
        targets.append(app["target"])
    for url in targets:
        u = urlparse(url)
        if u.scheme not in ("http", "https") or u.hostname not in allowed:
            raise ScopeError(f"{url} is not in authorized_hosts — add its host only with "
                             f"written permission, and prefer staging over production.")


class Gate:
    """Decides the verdict. A release is blocked by any finding at a block_on level."""

    def __init__(self, cfg):
        self.block_on = cfg.get("block_on", ["critical", "high"])
        bad = set(self.block_on) - set(LEVELS)
        if bad:
            raise ScopeError(f"Unknown block_on level(s): {bad}")

    def blocks(self, f):
        if f["severity"] not in self.block_on:
            return False
        # SOC triage is read-only shadow mode: its escalations never block a release.
        if f["tool"] == "soc":
            return False
        # The verifier may clear only a Hunter (AI) finding, never a scanner finding.
        if f["tool"] == "hunter" and f.get("verdict") == "likely_false":
            return False
        return True


class AuditLog:
    """Append-only JSONL where each entry carries the hash of the one before it.
    Editing or deleting any past line breaks the chain, which verify() detects."""

    GENESIS = "0" * 64

    def __init__(self, path):
        self.path = path
        self.prev = self.GENESIS
        self._lock = threading.Lock()  # agents record concurrently; keep the chain ordered
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    self.prev = json.loads(line)["hash"]

    @staticmethod
    def _hash(entry):
        return hashlib.sha256((entry["prev"] + json.dumps(entry, sort_keys=True)).encode()).hexdigest()

    def record(self, actor, action, target=""):
        with self._lock:
            entry = {"ts": round(time.time(), 3), "actor": actor, "action": action,
                     "target": str(target)[:300], "prev": self.prev}
            entry["hash"] = self._hash(entry)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
            self.prev = entry["hash"]
            return entry

    @staticmethod
    def verify(path):
        """True if the chain is intact end to end."""
        prev = AuditLog.GENESIS
        if not path.exists():
            return True
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            entry = json.loads(line)
            stored = entry.pop("hash")
            if entry["prev"] != prev or AuditLog._hash(entry) != stored:
                return False
            prev = stored
        return True


def killswitch(out):
    """A STOP file next to the project halts the run before any agent touches a target."""
    return (out.parent / "STOP").exists()
