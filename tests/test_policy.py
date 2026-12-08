import os
import time

import pytest

from mudra.policy import PolicyError, PolicyStore, parse

BASE = """
version: "t1"
settings: {thresholds: {monitor: 30, step_up: 60, block: 85}}
agents:
  finance: {tools: [list_invoices, create_payment]}
rules:
  - id: pay.big
    description: big payments need a human
    decision: STEP_UP
    when: {tool: create_payment, args: {amount: {gt: 10000}}}
"""


def test_rule_matching():
    pol = parse(BASE)
    ctx = {"agent": "finance", "tool": "create_payment", "action": "write", "resource": "finance.payments",
           "classification": 2, "args": {"amount": 25000}}
    assert [r.id for r in pol.matching_rules(ctx)] == ["pay.big"]
    ctx["args"] = {"amount": 50}
    assert pol.matching_rules(ctx) == []


def test_invalid_policy_rejected():
    with pytest.raises(PolicyError):
        parse(BASE.replace("decision: STEP_UP", "decision: MAYBE"))
    with pytest.raises(PolicyError):
        parse(BASE.replace("gt: 10000", "approx: 10000"))


def test_unknown_agent_falls_back(tmp_path):
    pol = parse(BASE)
    assert "create_payment" not in pol.profile("brand-new-agent").tools


def test_hot_reload_keeps_last_good(tmp_path):
    p = tmp_path / "policy.yaml"
    p.write_text(BASE)
    events = []
    store = PolicyStore(p, on_reload=events.append)
    assert store.current().version == "t1"

    p.write_text(BASE.replace('"t1"', '"t2"'))
    os.utime(p, ns=(time.time_ns(), time.time_ns() + 1_000_000))
    assert store.current().version == "t2"
    assert events[-1]["accepted"]

    p.write_text("rules: [this is: not valid")
    os.utime(p, ns=(time.time_ns(), time.time_ns() + 2_000_000))
    assert store.current().version == "t2"  # broken edit rejected, previous policy kept
    assert not events[-1]["accepted"]
