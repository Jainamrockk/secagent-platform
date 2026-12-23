"""Verification and reporting agents (requirement: independent verification).

The verifier is a second, sceptical opinion. By design it can clear only a Hunter
(AI) finding — the control-plane gate ignores its verdict on scanner findings, so
a deterministic scanner result can never be argued away by a model.
"""
from ..core import ask
from .scanners import snippet


def verify_findings(cfg, repo, items):
    """Attach a verdict + note to each blocking finding (mutates in place)."""
    for f in items:
        if f["tool"] == "gitleaks":
            continue  # a leaked secret is not a judgement call
        r = ask(cfg["ai"], "You are a sceptical security reviewer. Try to disprove this finding using "
                'the code. Format {"verdict":"likely_real|likely_false|unsure","reason":"one line"}',
                {"finding": {k: f[k] for k in ("tool", "title", "where", "detail")},
                 "code": snippet(repo, f["where"])})
        f["verdict"] = r["verdict"] if r.get("verdict") in ("likely_real", "likely_false") else "unsure"
        f["note"] = f"{f['verdict']}: {r.get('reason', '')}"[:400]


def summarize(cfg, items):
    """Four-sentence management summary. AI-written, marked for human review."""
    r = ask(cfg["ai"], "You are a security lead. Summarise these findings for management in 4 plain "
            'sentences. Format {"summary":""}',
            [{k: f[k] for k in ("severity", "title", "where", "note")} for f in items[:60]])
    return str(r["summary"])[:2000]
