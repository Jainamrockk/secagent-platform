"""Orchestrator: control plane -> agents (parallel) -> verify -> gate -> report.

Exit code: 0 PASS, 1 FAIL (a blocking issue), 2 INCOMPLETE (an agent did not run).
Run:  python -m secagent.runner path/to/config.json
"""
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .control_plane import AuditLog, Gate, authorize, killswitch
from .core import LEVELS, ScopeError, Context, Slice
from .agents.aisec import ai_probes
from .agents.scanners import code_gitleaks, code_hunter, code_semgrep, code_trivy
from .agents.soc import soc_triage
from .agents.web import web_nuclei, web_zap
from .agents.review import summarize, verify_findings
from .report import render


def build_agents(cfg, repo):
    """Pick agents from what the config provides — the config is the scope."""
    agents = {}
    if repo:
        agents.update(semgrep=code_semgrep, gitleaks=code_gitleaks, trivy=code_trivy)
        if (cfg.get("ai") or {}).get("enabled"):
            agents["hunter"] = code_hunter
    if cfg.get("urls"):
        agents.update(nuclei=web_nuclei, zap=web_zap)
    if (cfg.get("ai_app") or {}).get("target"):
        agents["aisec"] = ai_probes
    if (cfg.get("soc") or {}).get("alerts"):
        agents["soc"] = soc_triage
    return agents


def main(path):
    path = Path(path).resolve()
    cfg = json.loads(path.read_text(encoding="utf-8"))
    cfg.setdefault("timeout", 1800)
    cfg.setdefault("block_on", ["critical", "high"])
    out = path.parent / "reports"
    out.mkdir(exist_ok=True)
    audit = AuditLog(out / "audit.jsonl")
    audit.record("control-plane", "scan-start", cfg.get("project", ""))

    try:
        gate = Gate(cfg)
        authorize(cfg)
    except ScopeError as e:
        audit.record("control-plane", "refused", str(e))
        sys.exit(f"Refused by control plane: {e}")

    repo = None
    if cfg.get("repo"):
        repo = (path.parent / cfg["repo"]).resolve()
        if not repo.is_dir():
            sys.exit(f"Repo folder not found: {repo}")
    # Resolve local Semgrep rule files relative to the config; leave registry refs (p/…) as-is.
    cfg["semgrep_rules"] = [str((path.parent / r).resolve()) if (path.parent / r).exists() else r
                           for r in cfg.get("semgrep_rules", ["p/default"])]

    agents = build_agents(cfg, repo)
    if not agents:
        sys.exit("Nothing to scan: set repo, urls, ai_app.target or soc.alerts in the config.")
    if killswitch(out):
        audit.record("control-plane", "killswitch-abort")
        sys.exit("Kill switch is set (STOP file present). Remove it to run.")

    ctx = Context(cfg=cfg, repo=repo, out=out, audit=audit)
    for name in agents:
        for old in out.glob(f"{name}*.json*"):
            old.unlink()  # never read a previous run's output

    def run_one(name):
        audit.record(name, "agent-start")
        try:
            s = agents[name](ctx)
            return name, s, f"OK, {len(s.findings)} findings"
        except Exception as e:  # noqa: BLE001
            return name, Slice(), f"FAILED: {type(e).__name__}: {e}"

    items, status, metrics = {}, {}, {}
    print(f"[*] Running {len(agents)} agents: {', '.join(agents)}", flush=True)
    with ThreadPoolExecutor(4) as pool:
        for name, s, state in pool.map(run_one, list(agents)):
            for f in s.findings:
                items[f["id"]] = f
            if s.metrics:
                metrics[name] = s.metrics
            status[name] = state
            audit.record(name, "agent-done", state)
            print(f"    {name}: {state}", flush=True)

    items = sorted(items.values(), key=lambda f: (LEVELS.index(f["severity"]), f["tool"], f["where"]))

    summary = ""
    if (cfg.get("ai") or {}).get("enabled") and items:
        try:
            # Verify blocking code/web/AI findings; SOC triage is scored by its own metrics.
            verify_findings(cfg, repo, [f for f in items
                                        if f["severity"] in gate.block_on and f["tool"] != "soc"])
            summary = summarize(cfg, items)
            status["verifier"] = "OK"
        except Exception as e:  # noqa: BLE001
            status["verifier"] = f"FAILED: {type(e).__name__}: {e}"

    blocking = [f for f in items if gate.blocks(f)]
    failed = {t for t, s in status.items() if s.startswith("FAILED")}
    verdict = "FAIL" if blocking else "INCOMPLETE" if failed else "PASS"

    hist = out / "history.json"
    before = json.loads(hist.read_text(encoding="utf-8")) if hist.exists() else {}
    now = {f["id"]: f["tool"] for f in items}
    new = set(now) - set(before)
    fixed = {i for i, t in before.items() if i not in now and t in agents and t not in failed}
    hist.write_text(json.dumps({**{i: t for i, t in before.items() if i not in fixed}, **now}), encoding="utf-8")

    integrity = AuditLog.verify(out / "audit.jsonl")
    (out / "report.html").write_text(
        render(cfg, verdict, items, status, summary, new, fixed, metrics, integrity), encoding="utf-8")
    (out / "findings.json").write_text(
        json.dumps(dict(verdict=verdict, scanners=status, metrics=metrics, findings=items), indent=2),
        encoding="utf-8")
    audit.record("control-plane", "scan-end", verdict)
    print(f"\n{verdict}: {len(blocking)} blocking, {len(items)} total, {len(new)} new, {len(fixed)} fixed")
    print(f"Report: {out / 'report.html'}")
    return {"PASS": 0, "FAIL": 1, "INCOMPLETE": 2}[verdict]


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python -m secagent.runner config.json")
    sys.exit(main(sys.argv[1]))
