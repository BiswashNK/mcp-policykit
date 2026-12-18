import json

from mcp_policykit.audit import GENESIS, AuditLog, verify


def test_chain_and_verify(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for i in range(5):
        log.write(tool=f"t{i}", decision="allow")
    lines = [json.loads(x) for x in path.read_text().splitlines()]
    assert [x["seq"] for x in lines] == [1, 2, 3, 4, 5]
    assert lines[0]["prev_hash"] == GENESIS
    assert all(lines[i]["prev_hash"] == lines[i - 1]["hash"] for i in range(1, 5))
    assert verify(path).ok and verify(path).records == 5


def test_resumes_chain_across_restarts(tmp_path):
    path = tmp_path / "audit.jsonl"
    AuditLog(path).write(tool="a")
    second = AuditLog(path)
    second.write(tool="b")
    recs = [json.loads(x) for x in path.read_text().splitlines()]
    assert recs[1]["seq"] == 2 and recs[1]["prev_hash"] == recs[0]["hash"]
    assert recs[0]["session"] != recs[1]["session"]
    assert verify(path).ok


def test_detects_edit(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for t in ("a", "b", "c"):
        log.write(tool=t, decision="deny")
    lines = path.read_text().splitlines()
    lines[1] = lines[1].replace('"deny"', '"allow"')
    path.write_text("\n".join(lines) + "\n")
    r = verify(path)
    assert not r.ok and r.line == 2 and "modified" in r.error


def test_detects_deletion(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for t in ("a", "b", "c"):
        log.write(tool=t)
    lines = path.read_text().splitlines()
    path.write_text("\n".join([lines[0], lines[2]]) + "\n")
    r = verify(path)
    assert not r.ok and r.line == 2 and "chain broken" in r.error


def test_detects_garbage(tmp_path):
    path = tmp_path / "audit.jsonl"
    AuditLog(path).write(tool="a")
    with path.open("a") as f:
        f.write("not json\n")
    assert not verify(path).ok


def test_disabled_log_is_noop(tmp_path):
    log = AuditLog(None)
    assert not log.enabled and log.write(tool="x") is None
