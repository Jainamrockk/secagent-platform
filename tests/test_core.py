"""Tests that run without Docker, scanners or network. Run: pytest -q"""
import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from secagent.core import Context, finding, level  # noqa: E402
from secagent.control_plane import AuditLog, Gate, authorize, killswitch  # noqa: E402
from secagent import core  # noqa: E402
import pytest  # noqa: E402


def test_finding_id_is_stable():
    a = finding("semgrep", "r1", "high", "t", "app.py:3")
    b = finding("semgrep", "r1", "high", "different title", "app.py:3")
    assert a["id"] == b["id"]  # id ignores title, so new/fixed tracking is stable


def test_unknown_severity_is_medium_not_harmless():
    assert level("totally-unknown") == "medium"
    assert level("") == "medium"


def test_gate_blocks_and_exceptions():
    g = Gate({"block_on": ["critical", "high"]})
    assert g.blocks(finding("semgrep", "r", "high", "t", "x"))
    assert not g.blocks(finding("semgrep", "r", "medium", "t", "x"))
    # SOC escalations never block a release
    assert not g.blocks(finding("soc", "r", "critical", "t", "x"))
    # the verifier may clear only a Hunter finding
    cleared = finding("hunter", "ai", "high", "t", "x")
    cleared["verdict"] = "likely_false"
    assert not g.blocks(cleared)
    scanner = finding("semgrep", "ai", "high", "t", "x")
    scanner["verdict"] = "likely_false"  # ignored for scanners
    assert g.blocks(scanner)


def test_authorize_refuses_unscoped_but_allows_scoped():
    with pytest.raises(Exception):
        authorize({"urls": ["https://evil.example.com"], "authorized_hosts": []})
    authorize({"urls": ["https://staging.example.com"], "authorized_hosts": ["staging.example.com"]})


def test_audit_chain_detects_tampering(tmp_path):
    log = tmp_path / "audit.jsonl"
    a = AuditLog(log)
    a.record("cp", "scan-start")
    a.record("semgrep", "agent-done", "OK")
    assert AuditLog.verify(log) is True
    lines = log.read_text().splitlines()
    lines[0] = lines[0].replace("scan-start", "nothing-happened")  # tamper
    log.write_text("\n".join(lines) + "\n")
    assert AuditLog.verify(log) is False


def test_killswitch(tmp_path):
    out = tmp_path / "reports"
    out.mkdir()
    assert killswitch(out) is False
    (tmp_path / "STOP").write_text("")
    assert killswitch(out) is True


def test_hunter_drops_hallucinated_finding(tmp_path, monkeypatch):
    from secagent.agents import scanners
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def delete_user(uid):\n    db_delete(uid)\n")

    def fake_ask(ai, role, data):
        return {"findings": [
            {"line": 1, "quote": "def delete_user(uid):", "severity": "high",
             "title": "Missing authz", "why": "", "fix": ""},
            {"line": 2, "quote": "THIS TEXT IS NOT IN THE FILE", "severity": "critical", "title": "FAKE"},
        ]}
    monkeypatch.setattr(scanners, "ask", fake_ask)
    ctx = Context(cfg={"ai": {"max_files": 50}, "timeout": 60}, repo=repo, out=tmp_path / "reports",
                  audit=types.SimpleNamespace(record=lambda *a: None))
    (tmp_path / "reports").mkdir()
    out = scanners.code_hunter(ctx).findings
    assert len(out) == 1 and out[0]["title"] == "Missing authz"  # fake one dropped
