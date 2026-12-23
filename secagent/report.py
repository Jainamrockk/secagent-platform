"""Render the HTML report. Everything from a tool or model is escaped."""
import html
from datetime import datetime

from .core import LEVELS


def render(cfg, verdict, items, status, summary, new, fixed, metrics, integrity):
    e = lambda v: html.escape(str(v))
    count = {s: sum(f["severity"] == s for f in items) for s in LEVELS}
    color = {"PASS": "#137a45", "FAIL": "#b3201f", "INCOMPLETE": "#9a5b00"}[verdict]
    meaning = {
        "PASS": "No blocking issue was found by the agents that ran.",
        "FAIL": f"Blocking issues found. Do not release until every {' / '.join(cfg['block_on'])} issue is fixed.",
        "INCOMPLETE": "At least one agent did not run, so this result cannot be treated as safe.",
    }[verdict]
    tiles = "".join(f"<div class='tile {s}'><b>{count[s]}</b>{s}</div>" for s in LEVELS)
    scans = "".join(f"<tr><td>{e(t)}</td><td>{e(s)}</td></tr>" for t, s in status.items())
    audit = ("<span style='color:#4cc38a'>intact</span>" if integrity
             else "<span style='color:#ff6369'>BROKEN — audit log was altered</span>")

    mblocks = ""
    for agent, m in (metrics or {}).items():
        rows = "".join(f"<tr><td>{e(k)}</td><td>{e(v)}</td></tr>" for k, v in m.items())
        mblocks += f"<h3>{e(agent)} metrics</h3><table>{rows}</table>"

    cards = "".join(
        f"<section class='card {f['severity']}'><h3>{e(f['title'])}</h3>"
        f"<p class='meta'>{f['severity'].upper()} · {e(f['tool'])} · {e(f['rule'])}"
        f"{' · NEW' if f['id'] in new else ''}</p><p><b>Where:</b> <code>{e(f['where'])}</code></p>"
        + (f"<p>{e(f['detail'])}</p>" if f["detail"] and f["detail"] != f["title"] else "")
        + (f"<p><b>Fix:</b> {e(f['fix'])}</p>" if f["fix"] else "")
        + (f"<p><b>Verifier:</b> {e(f['note'])}</p>" if f["note"] else "") + "</section>"
        for f in items)

    return f"""<!DOCTYPE html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security report - {e(cfg['project'])}</title><style>
body{{font:16px/1.55 system-ui,sans-serif;max-width:880px;margin:auto;padding:24px;color:#1c2126;background:#fff}}
.verdict{{background:{color};color:#fff;padding:18px 22px;border-radius:8px}}.verdict h2{{margin:0 0 4px}}
.tiles{{display:flex;flex-wrap:wrap;gap:10px;margin:18px 0}}
.tile{{flex:1;min-width:90px;border-top:4px solid;padding:8px;background:#f5f6f7}}.tile b{{display:block;font-size:26px}}
.card{{border-left:5px solid;padding:4px 16px;margin:16px 0;background:#f8f9fa;break-inside:avoid}}
.critical{{border-color:#8f1414}}.high{{border-color:#d9480f}}.medium{{border-color:#c99400}}.low{{border-color:#3b7dbd}}.info{{border-color:#87909a}}
h3{{margin:12px 0 2px;font-size:17px}}.meta{{color:#56606a;margin:2px 0;font-size:14px}}
code,td,p{{overflow-wrap:anywhere}}td{{padding:6px 14px 6px 0;border-bottom:1px solid #ddd;vertical-align:top}}</style>
<h1>Security report: {e(cfg['project'])}</h1><p>{datetime.now():%d %b %Y, %H:%M} · Audit chain: {audit}</p>
<div class="verdict"><h2>{verdict}</h2>{e(meaning)}</div><div class="tiles">{tiles}</div>
<p>New since last run: <b>{len(new)}</b> · Fixed: <b>{len(fixed)}</b></p>
{f"<h2>Summary (AI-written, verify)</h2><p>{e(summary)}</p>" if summary else ""}
{f"<h2>Metrics</h2>{mblocks}" if mblocks else ""}
<h2>Agent coverage</h2><table>{scans}</table><h2>Findings</h2>{cards or "<p>None.</p>"}
<h2>Limits</h2><p>Automated agents miss business-logic flaws, many access-control flaws and unknown
vulnerabilities. A PASS does not prove the system is secure; add a manual penetration test.</p></html>"""
