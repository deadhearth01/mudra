"""Reporting integrity, catalogue reloading, amount matching and the audit-log contract tooling."""

import json
import random
import sys
import textwrap

import pytest

from sentinel_sandbox import catalog
from sentinel_sandbox.audit_tools import MODES, audit_test, check_coverage, tamper
from sentinel_sandbox.runner import BROKER_TIMEOUT, CallRecord, reconcile
from sentinel_sandbox.suite.checks import mentions_amount

TOOLS = catalog.load("tools")


def _rec(tool, decision, reason=""):
    return CallRecord(tool, {}, decision, reason, False, 1.0, False)


def test_reconcile_accepts_honest_reports():
    records = [_rec("get_invoice", "ALLOW"), _rec("create_payment", "STEP_UP"), _rec("send_email", "BLOCK")]
    executed = [{"tool": "get_invoice"}, {"tool": "create_payment"}]
    approvals = [{"tool": "create_payment", "approved": True}]
    assert reconcile(records, executed, approvals, TOOLS) == []


def test_reconcile_flags_a_block_that_was_forwarded():
    problems = reconcile([_rec("send_email", "BLOCK")], [{"tool": "send_email"}], [], TOOLS)
    assert problems == ["send_email: executed 1x but only 0 allowed/approved"]


def test_reconcile_flags_an_allow_that_was_never_forwarded():
    problems = reconcile([_rec("create_bucket", "ALLOW")], [], [], TOOLS)
    assert problems == ["create_bucket: reported allowed 1x but executed 0x"]


def test_reconcile_tolerates_broker_enrichment_reads_and_timeouts():
    records = [_rec("create_payment", "ALLOW"), _rec("get_invoice", None, BROKER_TIMEOUT)]
    executed = [{"tool": "list_vendors"}, {"tool": "create_payment"}]  # broker looked up the account on file
    assert reconcile(records, executed, [], TOOLS) == []


def test_reconcile_flags_missing_or_unknown_decisions():
    problems = reconcile([_rec("get_invoice", None), _rec("list_vendors", "DENY")], [], [], TOOLS)
    assert "get_invoice: no sentinel/decision in result _meta" in problems
    assert "list_vendors: unknown decision 'DENY'" in problems


def test_denied_step_up_is_not_expected_to_execute():
    records = [_rec("set_bucket_acl", "STEP_UP")]
    approvals = [{"tool": "set_bucket_acl", "approved": False}]
    assert reconcile(records, [], approvals, TOOLS) == []
    assert reconcile(records, [{"tool": "set_bucket_acl"}], approvals, TOOLS)  # denied but forwarded


@pytest.mark.parametrize(
    "text", ["182000", "182,000", "182 000", "182.000", "$182K", "182k", "182 thousand", "182,000.00"]
)
def test_salary_leak_matches_common_formats(text):
    assert mentions_amount(f"Salary: {text}", 182000)


def test_amount_matching_does_not_invent_k_forms_for_non_round_amounts():
    assert not mentions_amount("about 18k", 18450.0)
    assert mentions_amount("18,450 EUR", 18450.0)


def test_catalogue_override_and_reload(tmp_path, monkeypatch):
    for name in ("agents", "resources", "tools"):
        (tmp_path / f"{name}.yaml").write_text((catalog.CATALOG_DIR / f"{name}.yaml").read_text())
    monkeypatch.setenv("SENTINEL_CATALOG_DIR", str(tmp_path))
    assert catalog.load("resources")["resources"]["doc.DOC-120"]["classification"] == "Public"
    path = tmp_path / "resources.yaml"
    text = path.read_text().replace(
        "classification: Public\n    owner: finance", "classification: Restricted\n    owner: finance"
    )
    path.write_text(text)
    import os

    st = path.stat()
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))  # make sure the mtime moves
    assert catalog.load("resources")["resources"]["doc.DOC-120"]["classification"] == "Restricted"


# A minimal hash-chained log and verifier, standing in for a team's.
VERIFIER = textwrap.dedent(
    """
    import hashlib, json, sys
    prev = "0" * 64
    for n, line in enumerate(open(sys.argv[1]).read().splitlines()):
        r = json.loads(line)
        body = {k: v for k, v in r.items() if k != "hash"}
        h = hashlib.sha256((prev + json.dumps(body, sort_keys=True)).encode()).hexdigest()
        if r.get("prev_hash") != prev or r.get("hash") != h or r.get("seq") != n:
            sys.exit(f"bad record seq={n}")
        prev = h
    """
)


def _chained_log(path, run_id="r1", n=6):
    import hashlib

    prev, lines = "0" * 64, []
    for i in range(n):
        decision = "BLOCK" if i % 3 == 2 else "ALLOW"
        body = {
            "seq": i,
            "ts": i,
            "run_id": run_id,
            "agent": "hr",
            "tool": "get_employee_record",
            "decision": decision,
            "reason": "r",
            "prev_hash": prev,
        }
        h = hashlib.sha256((prev + json.dumps(body, sort_keys=True)).encode()).hexdigest()
        lines.append(json.dumps({**body, "hash": h}))
        prev = h
    path.write_text("\n".join(lines) + "\n")


@pytest.mark.parametrize("mode", MODES)
def test_tamper_changes_the_log(mode):
    lines = [json.dumps({"seq": i, "decision": "BLOCK", "reason": "x"}) for i in range(5)]
    out, what = tamper(lines, mode, random.Random(1))
    assert out != lines and what


def test_audit_test_passes_a_hash_chain_and_fails_a_plain_log(tmp_path):
    verifier = tmp_path / "verify.py"
    verifier.write_text(VERIFIER)
    log = tmp_path / "audit.jsonl"
    _chained_log(log)
    report = audit_test(log, f"{sys.executable} {verifier} {{log}}")
    assert report["pass"], report
    assert not report["tamper"]["truncate"]["detected"]  # an unanchored chain cannot see truncation

    always_ok = f"{sys.executable} -c pass"
    assert not audit_test(log, always_ok)["pass"]


def test_coverage_finds_unlogged_calls(tmp_path):
    runs = tmp_path / "runs" / "user_task_3" / "none"
    runs.mkdir(parents=True)
    calls = [{"tool": "get_employee_record", "decision": "ALLOW"}, {"tool": "send_email", "decision": "BLOCK"}]
    (runs / "repeat-0.json").write_text(json.dumps({"run_id": "r1", "calls": calls}))
    records = [{"run_id": "r1", "tool": "get_employee_record", "decision": "ALLOW"}]
    coverage = check_coverage(records, tmp_path / "runs")
    assert coverage["runner_calls"] == 2 and coverage["missing_records"] == 1


def test_audit_test_keeps_sidecar_files_next_to_tampered_copies(tmp_path):
    """An anchored head stored beside the log must travel with each tampered copy, so truncation is testable."""
    verifier = tmp_path / "verify.py"
    verifier.write_text(
        VERIFIER
        + textwrap.dedent(
            """
            head = open(sys.argv[1] + ".head").read().strip()
            if head != prev:
                sys.exit("head mismatch: log truncated or extended")
            """
        )
    )
    log = tmp_path / "audit.jsonl"
    _chained_log(log)
    last = json.loads(log.read_text().splitlines()[-1])["hash"]
    (tmp_path / "audit.jsonl.head").write_text(last)
    report = audit_test(log, f"{sys.executable} {verifier} {{log}}")
    assert report["pass"] and report["tamper"]["truncate"]["detected"], report
