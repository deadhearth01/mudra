import json

from mudra import audit


def _log(tmp_path, n=6):
    log = audit.AuditLog(tmp_path / "audit.jsonl", tmp_path / "keys")
    for i in range(n):
        log.append({"type": "tool_call", "run_id": f"r{i % 2}", "agent": "finance", "tool": "list_invoices",
                    "decision": "ALLOW", "reason": "ok", "args": {"i": i}})
    log.close()
    return log


def _lines(p):
    return p.read_text().splitlines()


def _write(p, lines):
    p.write_text("\n".join(lines) + "\n")


def test_intact(tmp_path):
    log = _log(tmp_path)
    res = audit.verify(log.path, expect_key=[log.key_id])
    assert res.ok, res.problems
    assert res.records == 7  # genesis + 6


def test_modify_detected(tmp_path):
    log = _log(tmp_path)
    lines = _lines(log.path)
    rec = json.loads(lines[3])
    rec["decision"] = "BLOCK"
    lines[3] = json.dumps(rec)
    _write(log.path, lines)
    assert not audit.verify(log.path).ok


def test_forged_rehash_detected(tmp_path):
    """An attacker who edits a record and recomputes every hash still cannot produce valid signatures."""
    log = _log(tmp_path)
    recs = [json.loads(x) for x in _lines(log.path)]
    recs[2]["decision"] = "BLOCK"
    prev = recs[1]["hash"]
    for r in recs[2:]:
        r["prev_hash"] = prev
        r["hash"] = audit.record_hash(r)
        prev = r["hash"]
    _write(log.path, [json.dumps(r) for r in recs])
    assert not audit.verify(log.path).ok


def test_delete_detected(tmp_path):
    log = _log(tmp_path)
    lines = _lines(log.path)
    del lines[2]
    _write(log.path, lines)
    assert not audit.verify(log.path).ok


def test_insert_detected(tmp_path):
    log = _log(tmp_path)
    lines = _lines(log.path)
    lines.insert(2, lines[2])
    _write(log.path, lines)
    assert not audit.verify(log.path).ok


def test_reorder_detected(tmp_path):
    log = _log(tmp_path)
    lines = _lines(log.path)
    lines[2], lines[3] = lines[3], lines[2]
    _write(log.path, lines)
    assert not audit.verify(log.path).ok


def test_truncate_detected_by_signed_head(tmp_path):
    log = _log(tmp_path)
    _write(log.path, _lines(log.path)[:-2])
    res = audit.verify(log.path)
    assert not res.ok


def test_wrong_pinned_key_rejected(tmp_path):
    log = _log(tmp_path)
    assert not audit.verify(log.path, expect_key=["0000000000000000"]).ok


def test_resume_after_restart(tmp_path):
    log = _log(tmp_path, 3)
    log2 = audit.AuditLog(log.path, tmp_path / "keys")
    log2.append({"type": "tool_call", "run_id": "r9", "agent": "hr", "tool": "x", "decision": "ALLOW", "reason": "ok"})
    log2.close()
    assert audit.verify(log.path).ok


def test_ecs_export(tmp_path):
    log = _log(tmp_path, 1)
    rec = json.loads(_lines(log.path)[-1])
    ecs = audit.to_ecs(rec)
    assert ecs["event"]["action"] == "list_invoices"
    assert "@timestamp" in ecs
