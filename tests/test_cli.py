import pytest

from mcp_policykit.audit import AuditLog
from mcp_policykit.cli import main

from .conftest import EXAMPLE_POLICY


def test_check(capsys):
    assert main(["check", str(EXAMPLE_POLICY)]) == 0
    assert "4 roles" in capsys.readouterr().out


def test_check_invalid(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: 1\nroles: {}\n")
    with pytest.raises(SystemExit, match="invalid policy"):
        main(["check", str(bad)])


def test_explain_allow_and_deny(capsys):
    assert main(["explain", str(EXAMPLE_POLICY), "-r", "analyst", "-t", "run_sql", "-a", '{"sql": "select 1"}']) == 0
    assert (
        main(["explain", str(EXAMPLE_POLICY), "-r", "analyst", "-t", "run_sql", "-a", '{"sql": "drop table x"}']) == 1
    )
    out = capsys.readouterr().out
    assert "ALLOW" in out and "DENY" in out and "read-only SQL" in out


def test_verify(tmp_path, capsys):
    log = tmp_path / "a.jsonl"
    AuditLog(log).write(tool="x")
    assert main(["verify", str(log)]) == 0
    log.write_text(log.read_text().replace('"x"', '"y"'))
    assert main(["verify", str(log)]) == 1
    assert "TAMPERED" in capsys.readouterr().out


def test_run_requires_command():
    with pytest.raises(SystemExit, match="missing upstream"):
        main(["run", "-p", str(EXAMPLE_POLICY), "--"])
