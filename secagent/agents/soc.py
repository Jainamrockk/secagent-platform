"""SOC triage in shadow mode (requirement SOC §5.3), read-only.

Follows the design the research found works (report §6.2): group alerts
deterministically first (never hand raw telemetry to the model), then let the
model decide escalate/dismiss — but dismissing needs explicit benign evidence,
so absence of evidence escalates. Nothing here writes to any security tool, and
its escalations never block a release (the control-plane gate ignores tool=soc).

Input: a JSONL file of normalised alerts. Each line is one alert, e.g.
  {"rule":"ssh_bruteforce","src_ip":"10.0.0.5","severity":"high","label":"malicious"}
`label` ("malicious"/"benign") is optional; when present it scores the agent.
"""
import json
from collections import defaultdict
from pathlib import Path

from ..core import Slice, ask, finding, level


def _verdict(ctx, rep, size):
    try:
        r = ask(ctx.cfg["ai"], "You are a SOC strategist. Decide escalate or dismiss for this alert "
                "group. To dismiss you must cite explicit benign evidence from the fields; absence of "
                'evidence means escalate. Format {"verdict":"escalate|dismiss","evidence":"","reason":""}',
                {"group_size": size, "alert": rep})
        verdict, reason = r.get("verdict"), str(r.get("reason", ""))
        if verdict == "dismiss" and not str(r.get("evidence", "")).strip():
            return "escalate", "dismissed without evidence -> escalated"
        return (verdict if verdict in ("escalate", "dismiss") else "escalate"), reason
    except Exception as e:  # noqa: BLE001 - never silently drop an alert
        return "escalate", f"triage error -> fail-safe escalate ({type(e).__name__})"


def soc_triage(ctx):
    cfg = ctx.cfg["soc"]
    path = Path(cfg["alerts"])
    if not path.is_absolute():
        path = (ctx.out.parent / cfg["alerts"]).resolve()
    alerts = [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]

    groups = defaultdict(list)
    for a in alerts:
        groups[(a.get("rule"), a.get("src_ip"))].append(a)

    tp = fp = fn = tn = escalated = 0
    s = Slice()
    for grp in groups.values():
        rep = grp[0]
        ctx.audit.record("soc", "triage", rep.get("rule", "alert"))
        verdict, reason = _verdict(ctx, rep, len(grp))
        if verdict == "escalate":
            escalated += len(grp)
            s.findings.append(finding("soc", str(rep.get("rule", "alert")),
                              level(rep.get("severity", "medium")),
                              f"Escalated: {rep.get('rule', 'alert')}",
                              f"src {rep.get('src_ip', '?')}", "", f"{len(grp)} alert(s); {reason}"))
        truth = rep.get("label")
        if truth == "malicious":
            tp, fn = (tp + 1, fn) if verdict == "escalate" else (tp, fn + 1)
        elif truth == "benign":
            fp, tn = (fp + 1, tn) if verdict == "escalate" else (fp, tn + 1)

    m = {"alerts": len(alerts), "groups": len(groups), "escalated": escalated}
    if tp + fp + fn + tn:
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        m["f1"] = round(2 * prec * rec / (prec + rec), 3) if prec + rec else 0.0
        m["false_negative_rate"] = round(fn / (tp + fn), 3) if tp + fn else 0.0
        m["escalation_rate"] = round(escalated / len(alerts), 3) if alerts else 0.0
    s.metrics = m
    return s
