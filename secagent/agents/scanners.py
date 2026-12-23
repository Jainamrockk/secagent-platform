"""Code-security agents (requirement WEB white-box + the code slice).

Scanner agents (Semgrep, Gitleaks, Trivy) run a trusted binary locally or in
Docker and parse its output. The Hunter agent reads source with an LLM to catch
logic and access-control flaws the pattern scanners miss — with a guard that drops
any finding whose quoted line is not actually in the file (anti-hallucination).
"""
import json
import re
import shutil
import subprocess

from ..core import ScanError, Slice, ask, finding

IMAGES = {
    "semgrep": "semgrep/semgrep",
    "gitleaks": "zricethezav/gitleaks:latest",
    "trivy": "aquasec/trivy:latest",
}
SOURCE = {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".php", ".rb", ".cs", ".kt", ".rs"}
SKIP = {"node_modules", ".git", ".venv", "venv", "dist", "build", "vendor", "__pycache__"}


def execute(tool, args, repo, out, ok, timeout):
    """Run a scanner locally if installed, else via its Docker image. `args` is a
    function (src, out) -> list so the same call works with host or container paths."""
    if shutil.which(tool):
        cmd = [tool] + args(str(repo), str(out))
    elif shutil.which("docker"):
        cmd = ["docker", "run", "--rm", "-v", f"{out}:/out"]
        if repo:
            cmd += ["-v", f"{repo}:/src:ro"]
        cmd += [IMAGES[tool]] + (["semgrep"] if tool == "semgrep" else []) + args("/src", "/out")
    else:
        raise ScanError(f"{tool} is not installed and Docker is not available")
    try:
        run = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                             errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ScanError(f"timed out after {timeout}s")
    if run.returncode not in ok:
        raise ScanError(f"exit {run.returncode}: {(run.stderr or run.stdout).strip()[-400:]}")


def load(path):
    if not path.exists():
        raise ScanError("scanner produced no output file")
    return json.loads(path.read_text(encoding="utf-8") or "null")


def relative(path, repo):
    path = str(path).replace("\\", "/")
    for root in (str(repo).replace("\\", "/"), "/src"):
        if path.startswith(root + "/"):
            return path[len(root) + 1:]
    return path


def snippet(repo, where, span=25):
    """The code around a finding, for the verifier to read. Stays inside the repo."""
    m = re.match(r"(.+?):(\d+)", str(where))
    if not (repo and m):
        return ""
    path = (repo / m[1]).resolve()
    if repo not in path.parents or not path.is_file():
        return ""
    n = int(m[2])
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return "\n".join(f"{i}: {t}" for i, t in enumerate(lines[max(0, n - span - 1):n + span],
                                                        max(1, n - span)))


# ------------------------------------------------------------------- scanners
def code_semgrep(ctx):
    rules = [x for r in ctx.cfg.get("semgrep_rules", ["p/default"]) for x in ("--config", r)]
    execute("semgrep", lambda s, o: ["scan", *rules, "--metrics=off", "--disable-version-check",
            "--json", "--output", f"{o}/semgrep.json", s], ctx.repo, ctx.out, (0,), ctx.cfg["timeout"])
    data = load(ctx.out / "semgrep.json")
    fatal = [e for e in data.get("errors", []) if e.get("level") == "error"]
    if fatal:
        raise ScanError(f"{len(fatal)} scan errors: {fatal[0].get('message', '')[:200]}")
    out = []
    for r in data["results"]:
        x = r["extra"]
        out.append(finding("semgrep", r["check_id"], x["severity"], x["message"].split(". ")[0][:220],
                   f"{relative(r['path'], ctx.repo)}:{r['start']['line']}", x.get("fix", ""), x["message"]))
    return Slice(findings=out)


def code_gitleaks(ctx):
    mode = "git" if (ctx.repo / ".git").exists() else "dir"
    execute("gitleaks", lambda s, o: [mode, s, "--redact", "--no-banner", "--exit-code", "0",
            "--report-format", "json", "--report-path", f"{o}/gitleaks.json"],
            ctx.repo, ctx.out, (0,), ctx.cfg["timeout"])
    out = []
    for r in load(ctx.out / "gitleaks.json") or []:
        commit = f" (commit {r['Commit'][:8]})" if r.get("Commit") else ""
        out.append(finding("gitleaks", r["RuleID"], "critical", f"Exposed secret: {r['RuleID']}",
                   f"{relative(r['File'], ctx.repo)}:{r['StartLine']}{commit}",
                   "Revoke and rotate this secret, then move it to a secret manager. "
                   "Deleting the line is not enough.", r.get("Description", "")))
    return Slice(findings=out)


def code_trivy(ctx):
    execute("trivy", lambda s, o: ["fs", "--scanners", "vuln,misconfig", "--format", "json",
            "--output", f"{o}/trivy.json", s], ctx.repo, ctx.out, (0,), ctx.cfg["timeout"])
    out = []
    for r in load(ctx.out / "trivy.json").get("Results") or []:
        for v in r.get("Vulnerabilities") or []:
            fixed = v.get("FixedVersion")
            out.append(finding("trivy", v["VulnerabilityID"], v["Severity"],
                       f"{v['PkgName']} {v['InstalledVersion']}: {v.get('Title', v['VulnerabilityID'])}",
                       f"{r['Target']} ({v['PkgName']})",
                       f"Upgrade to {fixed}" if fixed else "No fixed version yet; mitigate or replace",
                       v.get("Description", "")[:600]))
        for m in r.get("Misconfigurations") or []:
            line = (m.get("CauseMetadata") or {}).get("StartLine", "")
            out.append(finding("trivy", m["ID"], m["Severity"], m["Title"],
                       f"{r['Target']}:{line}".rstrip(":"), m.get("Resolution", ""), m.get("Message", "")))
    return Slice(findings=out)


def code_hunter(ctx):
    """AI source review. Each returned finding must quote a line that is really there."""
    repo, out = ctx.repo, ctx.out
    files = [p for p in sorted(repo.rglob("*")) if p.suffix in SOURCE and p.is_file()
             and not p.is_symlink() and not SKIP & set(p.relative_to(repo).parts) and out not in p.parents]
    limit = ctx.cfg["ai"].get("max_files", 200)
    if len(files) > limit:
        raise ScanError(f"{len(files)} source files over max_files={limit}; raise it or split the repo")
    results = []
    for p in files:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        name = p.relative_to(repo).as_posix()
        for start in range(0, len(lines), 400):
            code = "\n".join(f"{i}: {t}" for i, t in enumerate(lines[start:start + 420], start + 1))
            reply = ask(ctx.cfg["ai"], "You are a defensive code reviewer. Report only real, reachable "
                        "flaws in access control, authentication, business logic, or unsafe data flow. "
                        'Format {"findings":[{"line":1,"quote":"exact text of that line","severity":'
                        '"critical|high|medium|low","title":"","why":"","fix":""}]}. Empty list is fine.',
                        {"file": name, "code": code})
            for f in reply.get("findings", []):
                n = int(f["line"])
                quote = str(f.get("quote", "")).strip()
                if 1 <= n <= len(lines) and quote and quote in lines[n - 1]:
                    results.append(finding("hunter", "ai-review", f["severity"], str(f["title"])[:220],
                                   f"{name}:{n}", str(f.get("fix", "")), str(f.get("why", ""))))
    return Slice(findings=results)
