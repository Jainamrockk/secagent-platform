"""Web and API offensive agents (requirement WEB §5.2), non-intrusive by default.

Both run only against hosts the control plane has already authorized. Nuclei and
ZAP baseline are passive/safe profiles — `dos,fuzz,intrusive` templates are
excluded. Active exploitation and state-changing attacks are out of scope.
"""
import json

from ..core import Slice, finding
from .scanners import IMAGES, execute, load

IMAGES["nuclei"] = "projectdiscovery/nuclei:latest"
IMAGES["zap"] = "ghcr.io/zaproxy/zaproxy:stable"


def web_nuclei(ctx):
    out = ctx.out
    results = []
    for i, url in enumerate(ctx.cfg["urls"]):
        name = f"nuclei{i}.jsonl"
        (out / name).unlink(missing_ok=True)
        execute("nuclei", lambda s, o: ["-u", url, "-jsonl", "-o", f"{o}/{name}", "-rl", "20",
                "-exclude-tags", "dos,fuzz,intrusive", "-silent"], None, out, (0,), ctx.cfg["timeout"])
        if (out / name).exists():
            for row in (out / name).read_text(encoding="utf-8").splitlines():
                r = json.loads(row)
                results.append(finding("nuclei", r["template-id"], r["info"]["severity"],
                               r["info"]["name"], r.get("matched-at", url),
                               r["info"].get("remediation", ""), r["info"].get("description", "")))
    return Slice(findings=results)


def web_zap(ctx):
    out = ctx.out
    out.chmod(0o777)  # the ZAP container runs as another user
    results = []
    for i, url in enumerate(ctx.cfg["urls"]):
        name = f"zap{i}.json"
        (out / name).unlink(missing_ok=True)
        execute("zap", lambda s, o: ["zap-baseline.py", "-t", url, "-J", name, "-I"],
                None, out, (0,), ctx.cfg["timeout"])
        for site in load(out / name).get("site", []):
            for a in site.get("alerts", []):
                results.append(finding("zap", a["pluginid"], a["riskdesc"].split(" ")[0], a["alert"],
                               site["@name"], a.get("solution", ""), a.get("desc", "")))
    return Slice(findings=results)
