#!/usr/bin/env python3
"""Web dashboard for SecAgent.

Run:  pip install -r requirements.txt
      python webapp.py            # http://127.0.0.1:5000

INTERNAL tool only: it runs agents and reads your configs. Keep it on 127.0.0.1;
do not expose it. Each project is a folder under ./projects/ with its own
config.json and reports/. AI-app and SOC slices are configured by editing that
config.json (see README); the form covers code + web scanning.
"""
import hmac
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

from flask import Flask, Response, abort, redirect, request, session, url_for
from markupsafe import escape

ROOT = Path(__file__).resolve().parent
PROJECTS = ROOT / "projects"
PROJECTS.mkdir(exist_ok=True)
LEVELS = ["critical", "high", "medium", "low", "info"]
NAME_RE = re.compile(r"[A-Za-z0-9 _-]{1,40}")

app = Flask(__name__)
app.secret_key = os.environ.get("SECAGENT_SECRET") or secrets.token_hex(16)
# Set SECAGENT_PASSWORD to require login. Required before binding to any non-local host.
PASSWORD = os.environ.get("SECAGENT_PASSWORD", "")
jobs = {}
lock = threading.Lock()


@app.before_request
def _require_login():
    if not PASSWORD or request.endpoint in ("login", "static"):
        return
    if not session.get("ok"):
        return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if not PASSWORD:
        return redirect(url_for("home"))
    msg = ""
    if request.method == "POST":
        if hmac.compare_digest(request.form.get("password", ""), PASSWORD):
            session["ok"] = True
            return redirect(url_for("home"))
        msg = "<p class='note' style='color:#ff6369'>Wrong password.</p>"
    return shell("Login", f"<h1>Sign in</h1><form method='post' class='card'>{msg}"
                 "<label>Password</label><input name='password' type='password' autofocus>"
                 "<p></p><button class='btn'>Sign in</button></form>")


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


def nm(name):
    name = (name or "").strip()
    if not NAME_RE.fullmatch(name):
        abort(400, "Project name: letters, numbers, space, _ or - only (max 40).")
    return name


def pdir(name):
    d = PROJECTS / nm(name)
    if not d.is_dir():
        abort(404)
    return d


def result(name):
    f = PROJECTS / name / "reports" / "findings.json"
    try:
        return json.loads(f.read_text(encoding="utf-8")) if f.exists() else None
    except (ValueError, OSError):
        return None


def counts(data):
    c = {s: 0 for s in LEVELS}
    for f in (data or {}).get("findings", []):
        c[f["severity"]] = c.get(f["severity"], 0) + 1
    return c


def run_scan(name):
    job = jobs[name]
    cfg = PROJECTS / name / "config.json"
    try:
        # encoding/errors on Popen need Python 3.6+; this project requires 3.12 (requirements.txt),
        # so the py3.6-compat rule is a verified false positive here.
        proc = subprocess.Popen([sys.executable, str(ROOT / "run.py"), str(cfg)],  # nosemgrep
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, encoding="utf-8", errors="replace")
        for line in proc.stdout:
            if line.rstrip():
                with lock:
                    job["log"].append(line.rstrip())
        proc.wait()
        with lock:
            f = PROJECTS / name / "reports" / "findings.json"
            done = f.exists() and f.stat().st_mtime >= job["started"]
            job["state"] = "done" if done else "error"
            if not done:
                job["log"].append("Scan did not complete — check config (repo path, authorized_hosts).")
    except Exception as e:  # noqa: BLE001
        with lock:
            job["state"] = "error"
            job["log"].append(f"Could not start scan: {e}")


def shell(title, body):
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{escape(title)}</title><style>
:root{{--bg:#0f1419;--card:#1a212b;--line:#2a3441;--txt:#e4e8ee;--mut:#8b97a6;--acc:#4c9aff}}
*{{box-sizing:border-box}}body{{margin:0;font:15px/1.55 system-ui,sans-serif;background:var(--bg);color:var(--txt)}}
a{{color:var(--acc);text-decoration:none}}a:hover{{text-decoration:underline}}
header{{background:var(--card);border-bottom:1px solid var(--line);padding:14px 22px;display:flex;gap:14px;align-items:center}}
header b{{font-size:18px}}main{{max-width:960px;margin:22px auto;padding:0 18px}}
header form{{margin-left:auto}}header .out{{background:none;border:1px solid var(--line);color:var(--mut);border-radius:6px;padding:5px 12px;cursor:pointer}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin:14px 0}}
.grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:14px}}
.tiles{{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0}}
.tile{{flex:1;min-width:76px;background:var(--bg);border:1px solid var(--line);border-top-width:3px;border-radius:7px;padding:8px;text-align:center}}
.tile b{{display:block;font-size:22px}}.tile span{{color:var(--mut);font-size:12px;text-transform:uppercase}}
.critical{{border-top-color:#e5484d}}.high{{border-top-color:#f76808}}.medium{{border-top-color:#ffb224}}.low{{border-top-color:#4c9aff}}.info{{border-top-color:#6e7681}}
.v{{display:inline-block;padding:3px 12px;border-radius:6px;font-weight:700;font-size:13px}}
.PASS{{background:#10351f;color:#4cc38a}}.FAIL{{background:#3a1416;color:#ff6369}}.INCOMPLETE{{background:#3a2a08;color:#ffca58}}
.badge{{font-size:11px;font-weight:700;padding:2px 7px;border-radius:5px;text-transform:uppercase;color:#0f1419}}
.b-critical{{background:#e5484d}}.b-high{{background:#f76808}}.b-medium{{background:#ffb224}}.b-low{{background:#4c9aff}}.b-info{{background:#6e7681;color:#fff}}
.f{{border:1px solid var(--line);border-left-width:4px;border-radius:8px;padding:10px 14px;margin:10px 0;background:var(--bg)}}
.f.critical{{border-left-color:#e5484d}}.f.high{{border-left-color:#f76808}}.f.medium{{border-left-color:#ffb224}}.f.low{{border-left-color:#4c9aff}}.f.info{{border-left-color:#6e7681}}
.f h4{{margin:0 0 4px}}.meta{{color:var(--mut);font-size:13px;margin:3px 0}}
code{{background:#0b0e12;padding:1px 6px;border-radius:4px;font-size:13px;overflow-wrap:anywhere}}
.btn{{display:inline-block;background:var(--acc);color:#fff;border:0;border-radius:7px;padding:9px 18px;font-weight:600;cursor:pointer}}
.btn:hover{{filter:brightness(1.1);text-decoration:none}}.btn.d{{background:#3a1416;color:#ff6369}}
label{{display:block;margin:12px 0 4px;color:var(--mut);font-size:13px}}
input,textarea{{width:100%;background:var(--bg);border:1px solid var(--line);border-radius:7px;color:var(--txt);padding:9px;font:14px system-ui}}
.row{{display:flex;gap:16px;flex-wrap:wrap}}.row>div{{flex:1;min-width:200px}}
.log{{background:#0b0e12;border:1px solid var(--line);border-radius:7px;padding:12px;font:13px/1.5 ui-monospace,monospace;white-space:pre-wrap;max-height:260px;overflow:auto;color:#9fb3c8}}
.note{{color:var(--mut);font-size:13px}}.chip{{display:inline-block;background:var(--bg);border:1px solid var(--line);border-radius:20px;padding:4px 12px;font-size:13px;margin:2px;cursor:pointer}}
.chip.on{{background:var(--acc);color:#fff}}table{{width:100%;border-collapse:collapse}}td{{padding:5px 10px;border-bottom:1px solid var(--line);font-size:14px}}
</style></head><body><header><b>🛡️ SecAgent</b><a href="{url_for('home')}">Dashboard</a>
<a href="{url_for('new')}">+ New project</a>
{"<form method='post' action='/logout'><button class='out'>Sign out</button></form>" if PASSWORD and session.get('ok') else ""}
</header><main>{body}</main></body></html>"""


@app.get("/")
def home():
    cards = []
    for d in sorted(p for p in PROJECTS.iterdir() if p.is_dir()):
        data = result(d.name)
        c = counts(data)
        v = (data or {}).get("verdict", "—")
        tiles = "".join(f"<div class='tile {s}'><b>{c[s]}</b><span>{s[:4]}</span></div>" for s in LEVELS)
        cards.append(f"<a class='card' style='display:block' href='{url_for('project', name=d.name)}'>"
                     f"<div style='display:flex;justify-content:space-between;align-items:center'>"
                     f"<b style='font-size:17px'>{escape(d.name)}</b>"
                     f"<span class='v {v if v in ('PASS','FAIL','INCOMPLETE') else ''}'>{escape(v)}</span></div>"
                     f"<div class='tiles'>{tiles}</div></a>")
    inner = f"<div class='grid'>{''.join(cards)}</div>" if cards else \
        f"<div class='card'><p>No projects yet.</p><a class='btn' href='{url_for('new')}'>Create one</a></div>"
    return shell("SecAgent", f"<h1>Projects</h1>{inner}")


@app.route("/new", methods=["GET", "POST"])
def new():
    if request.method == "POST":
        name = nm(request.form.get("name"))
        d = PROJECTS / name
        if d.exists():
            abort(400, "A project with that name already exists.")
        split = lambda k: [x.strip() for x in re.split(r"[\s,]+", request.form.get(k, "")) if x.strip()]
        cfg = {"project": name, "repo": request.form.get("repo", "").strip() or None,
               "urls": split("urls"), "authorized_hosts": split("hosts"),
               "block_on": [s for s in LEVELS if request.form.get(f"block_{s}")] or ["critical", "high"],
               "semgrep_rules": split("rules") or ["p/default"],
               "ai": {"enabled": "ai_enabled" in request.form,
                      "url": request.form.get("ai_url", "").strip() or "http://localhost:11434/v1",
                      "model": request.form.get("ai_model", "").strip(),
                      "api_key_env": request.form.get("ai_key", "").strip(), "max_files": 200}}
        d.mkdir()
        (d / "config.json").write_text(json.dumps({k: v for k, v in cfg.items() if v is not None}, indent=2))
        return redirect(url_for("project", name=name))
    sev = "".join(f"<label style='display:inline-flex;gap:6px;align-items:center;margin-right:16px'>"
                  f"<input type='checkbox' name='block_{s}' {'checked' if s in ('critical', 'high') else ''} "
                  f"style='width:auto'> {s}</label>" for s in LEVELS)
    return shell("New project", f"""<h1>New project</h1><form method="post" class="card">
<label>Project name</label><input name="name" required placeholder="My Company App">
<label>Repo folder (absolute path) — blank for a web-only scan</label><input name="repo" placeholder="D:\\AI-Agent\\my-app">
<label>Semgrep rules — default p/default, or a local rules.yml path</label><input name="rules" placeholder="p/default">
<div class="card" style="background:#1d1308;border-color:#6b4e12"><b>Website scanning — authorization required</b>
<p class="note">Add a host only with <b>written permission</b>; prefer staging. Unlisted hosts are refused.</p>
<label>URLs (ZAP baseline + Nuclei, non-intrusive)</label><textarea name="urls" rows="2" placeholder="https://staging.example.com"></textarea>
<label>Authorized hosts</label><input name="hosts" placeholder="staging.example.com"></div>
<label>Block release on:</label><div>{sev}</div>
<div class="card" style="background:var(--bg)"><label style="display:inline-flex;gap:6px;align-items:center;margin:0">
<input type="checkbox" name="ai_enabled" style="width:auto"> Enable AI agents (Hunter + Verifier + Reporter)</label>
<p class="note">Needs an OpenAI-compatible endpoint. Use local Ollama to keep code in your network.</p>
<div class="row"><div><label>Endpoint URL</label><input name="ai_url" placeholder="http://localhost:11434/v1"></div>
<div><label>Model</label><input name="ai_model" placeholder="qwen2.5-coder:7b"></div>
<div><label>API key env var</label><input name="ai_key" placeholder="OPENAI_API_KEY"></div></div></div>
<button class="btn" type="submit">Create project</button></form>""")


@app.get("/p/<name>")
def project(name):
    pdir(name)
    cfg = json.loads((PROJECTS / name / "config.json").read_text(encoding="utf-8"))
    data = result(name)
    with lock:
        job = jobs.get(name)
        running = bool(job and job["state"] == "running")
        log = "\n".join(job["log"]) if job else ""
    c = counts(data)
    v = (data or {}).get("verdict", "never run")
    tiles = "".join(f"<div class='tile {s}'><b>{c[s]}</b><span>{s}</span></div>" for s in LEVELS)
    scan_rows = "".join(f"<div class='meta'>{escape(t)}: {escape(str(st))}</div>"
                        for t, st in (data or {}).get("scanners", {}).items())
    met = ""
    for agent, m in (data or {}).get("metrics", {}).items():
        rows = "".join(f"<tr><td>{escape(k)}</td><td>{escape(v2)}</td></tr>" for k, v2 in m.items())
        met += f"<p class='meta' style='margin-top:10px'><b>{escape(agent)}</b></p><table>{rows}</table>"
    chips = "<span class='chip on' data-sev='all'>all</span>" + "".join(
        f"<span class='chip' data-sev='{s}'>{s} {c[s]}</span>" for s in LEVELS if c[s])
    cards = []
    for f in (data or {}).get("findings", []):
        vn = f"<div class='meta'><b>Verifier:</b> {escape(f['note'])}</div>" if f.get("note") else ""
        fx = f"<div class='meta'><b>Fix:</b> {escape(f['fix'])}</div>" if f.get("fix") else ""
        cards.append(f"<div class='f {f['severity']}' data-sev='{f['severity']}'><h4>{escape(f['title'])}</h4>"
                     f"<div class='meta'><span class='badge b-{f['severity']}'>{f['severity']}</span> "
                     f"{escape(f['tool'])} · {escape(f['rule'])}</div>"
                     f"<div class='meta'><b>Where:</b> <code>{escape(f['where'])}</code></div>{fx}{vn}</div>")
    findings = (f"<div style='margin:10px 0'>{chips}</div>{''.join(cards)}" if cards
                else ("<p class='note'>No findings in the last run.</p>" if data else "<p class='note'>Not scanned yet.</p>"))
    report_link = f" · <a href='{url_for('report', name=name)}' target='_blank'>Full report ↗</a>" if data else ""
    poll = f"""<script>
const poll=()=>fetch('{url_for('status', name=name)}').then(r=>r.json()).then(j=>{{
document.getElementById('log').textContent=j.log;if(j.state!=='running')location.reload();else setTimeout(poll,1500);}});
{'poll();' if running else ''}
document.querySelectorAll('.chip').forEach(c=>c.onclick=()=>{{document.querySelectorAll('.chip').forEach(x=>x.classList.remove('on'));
c.classList.add('on');const s=c.dataset.sev;document.querySelectorAll('.f').forEach(f=>f.style.display=(s==='all'||f.dataset.sev===s)?'':'none');}});</script>"""
    body = f"""<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px">
<h1 style="margin:0">{escape(name)}</h1><span class="v {v if v in ('PASS','FAIL','INCOMPLETE') else ''}">{escape(str(v))}</span></div>
<div class="card"><div class="tiles">{tiles}</div>
<p class="meta">Repo: <code>{escape(str(cfg.get('repo') or '—'))}</code> · Blocks on: {escape(', '.join(cfg.get('block_on', [])))}
· AI: {'on' if cfg.get('ai', {}).get('enabled') else 'off'}{report_link}</p>
<form method="post" action="{url_for('scan', name=name)}" style="display:inline">
<button class="btn" {'disabled' if running else ''}>{'Scanning…' if running else '▶ Run scan'}</button></form>
<form method="post" action="{url_for('delete', name=name)}" style="display:inline"
onsubmit="return confirm('Delete this project and its reports?')"><button class="btn d">Delete</button></form></div>
{f'<div class="card"><b>Scan log</b><div class="log" id="log">{escape(log)}</div></div>' if log else ''}
{f'<div class="card"><b>Metrics</b>{met}</div>' if met else ''}
{f'<div class="card"><b>Agent coverage</b>{scan_rows}</div>' if scan_rows else ''}
<h2>Findings</h2>{findings}{poll}"""
    return shell(name, body)


@app.post("/p/<name>/scan")
def scan(name):
    pdir(name)
    with lock:
        if jobs.get(name, {}).get("state") == "running":
            return redirect(url_for("project", name=name))
        jobs[name] = {"state": "running", "log": [], "started": time.time()}
    threading.Thread(target=run_scan, args=(name,), daemon=True).start()
    return redirect(url_for("project", name=name))


@app.get("/p/<name>/status")
def status(name):
    with lock:
        job = jobs.get(name) or {"state": "idle", "log": []}
        return {"state": job["state"], "log": "\n".join(job["log"])}


@app.get("/p/<name>/report")
def report(name):
    f = pdir(name) / "reports" / "report.html"
    if not f.exists():
        abort(404)
    return Response(f.read_text(encoding="utf-8"), mimetype="text/html")


@app.post("/p/<name>/delete")
def delete(name):
    shutil.rmtree(pdir(name))
    with lock:
        jobs.pop(name, None)
    return redirect(url_for("home"))


if __name__ == "__main__":
    host = os.environ.get("SECAGENT_HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    # Safety: never expose this (it runs scanners and subprocesses) without a password.
    if host != "127.0.0.1" and not PASSWORD:
        sys.exit("Refusing to bind to a non-local host without SECAGENT_PASSWORD set. "
                 "Set SECAGENT_PASSWORD (and run behind HTTPS / a private network).")
    if not shutil.which("docker"):
        print("Note: Docker not found — Gitleaks/Trivy/ZAP/Nuclei need it. Semgrep works without it.")
    print(f"SecAgent on http://{host}:{port}  (auth: {'on' if PASSWORD else 'OFF — local only'})")
    app.run(host=host, port=port, debug=False)
