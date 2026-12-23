# SecAgent — governed multi-agent security scanner

AI agents **discover**, deterministic code **proves**, a control plane **enforces scope**,
and humans **sign off**. Built to the principles in the company AI-and-Cybersecurity
research report and sized as the thin slice for the 90-day MVP.

> **Authorized use only.** Scan systems you own or have **written permission** to test.
> Prefer staging over production. This tool does **non-intrusive** testing and does not
> perform active exploitation or state-changing attacks.

---

## What it does

Agents run in parallel, their findings are merged, blocking ones are independently
verified, a code gate decides the verdict, and a report is written. Every action is
recorded in a tamper-evident audit log.

```
control plane ─┬─ scanners (Semgrep · Gitleaks · Trivy)  ┐
               ├─ Hunter (AI source review)              │ findings
               ├─ Web/API (Nuclei · ZAP baseline)        ├─► verifier ─► gate ─► report
               ├─ AI-app probes (OWASP Agentic)          │               (verdict + audit)
               └─ SOC triage (shadow mode)               ┘
```

**Verdict / exit code:** `0` PASS · `1` FAIL (a blocking finding) · `2` INCOMPLETE (an agent failed to run).
A FAIL in CI blocks the release.

---

## Quick start

```bash
pip install -r requirements.txt     # Flask (for the dashboard)
pip install semgrep                 # Semgrep runs locally; others use Docker

# CLI, on the bundled vulnerable sample (no Docker, no AI needed for Semgrep):
python run.py examples/config.json

# Web dashboard:
python webapp.py                    # http://127.0.0.1:5000
```

Gitleaks, Trivy, Nuclei and ZAP run automatically via Docker if their binaries
aren't installed, so start Docker Desktop to get the full set.

---

## Design principles → where they live (report §10)

| Principle | Module |
|---|---|
| Deterministic control plane (scope, gate in code) | `secagent/control_plane.py` |
| Independent verification (finder ≠ confirmer) | `secagent/agents/review.py` + `Gate.blocks` |
| Anti-hallucination (quoted line must exist) | `secagent/agents/scanners.py` `code_hunter` |
| Tamper-evident audit trail | `control_plane.py` `AuditLog` (hash-chained) |
| Kill switch | `control_plane.py` `killswitch` (a `STOP` file) |
| Human sign-off | gate blocks release; humans clear findings |

## Requirement-ID map (90-day MVP)

| ID | Requirement | Status in this repo |
|---|---|---|
| **PLT** | Control plane, sandbox, audit, kill switch | ✅ control plane + audit + kill switch; ⬜ microVM sandbox (runs scanners in Docker today) |
| **WEB** §5.2 | Web/API offensive, verified-only | ✅ scanners + Hunter + Nuclei/ZAP + verifier |
| **AIS** §5.1 | AI-app security, OWASP Agentic | 🟡 `aisec.py` probe harness (starter set; extend `PROBES`) |
| **SOC** §5.3 | Shadow-mode triage, scored | 🟡 `soc.py` grouping + strategist + F1/FN metrics |
| **GOV** | Scope enforced, audit, no out-of-scope | ✅ `authorize()` refuses unlisted hosts; audit chain |

✅ working · 🟡 working MVP slice, extend · ⬜ not yet

---

## Configuration

See `config.example.json`. Code + web scanning is also configurable from the
dashboard; the AI-app and SOC slices are set in `config.json`:

```jsonc
{
  "repo": "D:\\AI-Agent\\my-app",            // code + Hunter scan
  "urls": ["https://staging.example.com"],   // web scan (host must be authorized)
  "authorized_hosts": ["staging.example.com"],
  "ai_app": { "target": "http://localhost:8000/v1", "model": "my-app" },  // AIS probes
  "soc":    { "alerts": "examples/alerts.jsonl" },                        // SOC triage
  "ai":     { "enabled": true, "url": "http://localhost:11434/v1", "model": "qwen2.5-coder:7b" }
}
```

- **AI agents** (Hunter, Verifier, Reporter) need an OpenAI-compatible endpoint.
  Use local **Ollama** to keep code inside your network, or a hosted API via `api_key_env`.
- **SOC alerts** are a JSONL file; an optional `"label"` (`malicious`/`benign`) scores the agent (F1, false-negative rate).

---

## Governance before you run (report §10.2)

1. Written authority map for every system tested, by legal entity.
2. Hosts in `authorized_hosts` only with that written permission; staging first.
3. The audit log (`reports/audit.jsonl`) is hash-chained — keep it; `AuditLog.verify()` checks it.
4. Drop a `STOP` file in the project folder to halt all agents.

## Tests

```bash
pip install pytest && pytest -q
```

## Limits

Automated agents miss business-logic and many access-control flaws, and vary
between runs. A PASS does not prove the system is secure — it complements, not
replaces, a manual penetration test.
