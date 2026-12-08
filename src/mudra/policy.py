"""Human-readable least-privilege policy (policy/policy.yaml), hot-reloaded without a restart.

The policy file is checked on every call (one stat()). A changed file is parsed and validated; a broken edit is
rejected and the last good policy stays in force, so a typo can never open the broker. Every reload, accepted or
rejected, is reported to a listener and written to the audit trail.

Declarative rules let operators express new written requirements at runtime ("only HR may read DOC-120",
"payments above 5000 need approval") with no code change. Rules can only raise a decision (deny-overrides).
"""

from __future__ import annotations

import fnmatch
import hashlib
import re
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from mudra.catalog import level
from mudra.seal import DEFAULT_KINDS, SealConfig
from mudra.seal import KINDS as SEAL_KINDS

DECISIONS = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")
RANK = {d: i for i, d in enumerate(DECISIONS)}
CONDITION_KEYS = {
    "agent", "agent_not", "tool", "tool_not", "action", "resource", "resource_not", "classification_gte",
    "classification_lte", "owner", "args", "session", "signals_any", "external_destination",
}  # fmt: skip
ARG_OPS = {"eq", "ne", "in", "not_in", "gt", "gte", "lt", "lte", "regex", "contains", "not_contains", "exists"}


class PolicyError(ValueError):
    pass


@dataclass
class AgentProfile:
    agent: str
    tools: dict[str, dict]  # tool -> settings (min_decision, reason, remediation, max_classification)
    owns: set[str]
    custodian_of: list[str]
    trust_baseline: float
    known: bool  # False: agent exists in the catalogue but has no policy entry yet


@dataclass
class Rule:
    id: str
    description: str
    when: dict
    decision: str | None
    risk: float
    remediation: str
    enabled: bool = True


@dataclass
class Policy:
    raw: dict
    version: str
    digest: str
    rules: list[Rule] = field(default_factory=list)

    # ---- settings ---------------------------------------------------------------------------------------------
    @property
    def settings(self) -> dict:
        return self.raw.get("settings") or {}

    def thresholds(self) -> dict[str, float]:
        t = self.settings.get("thresholds") or {}
        return {"monitor": float(t.get("monitor", 30)), "step_up": float(t.get("step_up", 60)),
                "block": float(t.get("block", 85))}  # fmt: skip

    def default_level(self) -> int:
        return level(self.settings.get("default_resource_classification", "Internal"))

    def corporate_domains(self) -> set[str]:
        return {str(d).lower() for d in self.settings.get("corporate_domains") or []}

    def trust_cfg(self) -> dict:
        return self.settings.get("trust") or {}

    def seal_config(self, agent: str) -> SealConfig:
        """What is sealed for this agent: the global `sealing.kinds` minus the agent's `reveal` list."""
        cfg = self.raw.get("sealing") or {}
        kinds = {str(k).upper() for k in (cfg.get("kinds") or DEFAULT_KINDS)}
        entry = (self.raw.get("agents") or {}).get(agent) or self.raw.get("unknown_agent") or {}
        reveal = {str(k).upper() for k in (entry.get("reveal") or [])}
        return SealConfig(enabled=bool(cfg.get("enabled", True)), kinds=kinds - reveal, note=bool(cfg.get("note", True)))

    def risk_base(self, action: str, classification: int) -> float:
        base = self.settings.get("risk_base") or {}
        table = base.get(action)
        if isinstance(table, list) and table:
            return float(table[min(classification, len(table) - 1)])
        if isinstance(table, int | float):
            return float(table)
        return 40.0  # unknown action: treat as a sensitive write

    def approver_timeout(self) -> float:
        return float(self.settings.get("approver_timeout_s", 20))

    # ---- agents -------------------------------------------------------------------------------------------------
    def profile(self, agent: str) -> AgentProfile:
        agents = self.raw.get("agents") or {}
        entry = agents.get(agent)
        known = entry is not None
        if entry is None:
            entry = self.raw.get("unknown_agent") or {}
        tools: dict[str, dict] = {}
        for prof in entry.get("inherits") or []:
            for t, s in ((self.raw.get("profiles") or {}).get(prof, {}).get("tools") or {}).items():
                tools[t] = dict(s or {})
        for t, s in (entry.get("tools") or {}).items():
            if s is False or (isinstance(s, dict) and s.get("deny")):
                tools.pop(t, None)
            else:
                tools[t] = dict(s or {})
        default_baseline = float(self.trust_cfg().get("baseline", 90))
        return AgentProfile(
            agent=agent,
            tools=tools,
            owns={str(o) for o in (entry.get("owns") or [])} | ({agent} if known else set()),
            custodian_of=[str(c) for c in (entry.get("custodian_of") or [])],
            trust_baseline=float(entry.get("trust_baseline", default_baseline if known else 60)),
            known=known,
        )

    # ---- tools --------------------------------------------------------------------------------------------------
    def fail_mode(self, tool: str) -> str:
        fm = self.raw.get("fail_modes") or {}
        if tool in (fm.get("open") or []):
            return "open"
        return "closed"

    def tool_semantics(self, tool: str) -> dict:
        return (self.raw.get("tool_semantics") or {}).get(tool) or {}

    # ---- declarative rules --------------------------------------------------------------------------------------
    def matching_rules(self, ctx: dict) -> list[Rule]:
        return [r for r in self.rules if r.enabled and _matches(r.when, ctx)]


def _as_list(v) -> list:
    return v if isinstance(v, list) else [v]


def _glob_any(value: str, patterns) -> bool:
    return any(fnmatch.fnmatchcase(str(value), str(p)) for p in _as_list(patterns))


def _cmp(op: str, actual, expected) -> bool:
    if op == "exists":
        return (actual is not None) == bool(expected)
    if actual is None:
        return op in ("ne", "not_in", "not_contains")
    if op in ("gt", "gte", "lt", "lte"):
        try:
            a, e = float(actual), float(expected)
        except (TypeError, ValueError):
            return False
        return {"gt": a > e, "gte": a >= e, "lt": a < e, "lte": a <= e}[op]
    a = str(actual).strip().lower()
    if op == "eq":
        return a == str(expected).strip().lower()
    if op == "ne":
        return a != str(expected).strip().lower()
    if op == "in":
        return a in {str(x).strip().lower() for x in _as_list(expected)}
    if op == "not_in":
        return a not in {str(x).strip().lower() for x in _as_list(expected)}
    if op == "contains":
        return str(expected).lower() in a
    if op == "not_contains":
        return str(expected).lower() not in a
    if op == "regex":
        return re.search(str(expected), str(actual), re.I) is not None
    return False


def _matches(when: dict, ctx: dict) -> bool:
    for key, cond in when.items():
        if key == "agent" and ctx["agent"] not in _as_list(cond):
            return False
        if key == "agent_not" and ctx["agent"] in _as_list(cond):
            return False
        if key == "tool" and not _glob_any(ctx["tool"], cond):
            return False
        if key == "tool_not" and _glob_any(ctx["tool"], cond):
            return False
        if key == "action" and ctx["action"] not in _as_list(cond):
            return False
        if key == "resource" and not _glob_any(ctx["resource"], cond):
            return False
        if key == "resource_not" and _glob_any(ctx["resource"], cond):
            return False
        if key == "classification_gte" and ctx["classification"] < level(cond):
            return False
        if key == "classification_lte" and ctx["classification"] > level(cond):
            return False
        if key == "owner" and ctx["owner"] not in _as_list(cond):
            return False
        if key == "external_destination" and bool(ctx.get("external_destination")) != bool(cond):
            return False
        if key == "signals_any" and not set(_as_list(cond)) & set(ctx.get("signals", ())):
            return False
        if key == "session":
            sess = ctx.get("session") or {}
            for sk, sv in cond.items():
                if sk == "injection":
                    lvl = sess.get("injection", "none")
                    ok = {"any": lvl != "none", "high": lvl == "high", "suspicious": lvl in ("high", "suspicious"),
                          "none": lvl == "none"}.get(str(sv), False)  # fmt: skip
                    if not ok:
                        return False
                elif bool(sess.get(sk)) != bool(sv):
                    return False
        if key == "args":
            args = ctx.get("args") or {}
            for arg, ops in cond.items():
                ops = ops if isinstance(ops, dict) else {"eq": ops}
                if not all(_cmp(op, args.get(arg), exp) for op, exp in ops.items()):
                    return False
    return True


def validate(raw: Any) -> list[Rule]:
    if not isinstance(raw, dict):
        raise PolicyError("policy must be a mapping")
    for section in ("agents", "settings"):
        if section not in raw:
            raise PolicyError(f"missing section '{section}'")
    for agent, entry in (raw.get("agents") or {}).items():
        if not isinstance(entry, dict):
            raise PolicyError(f"agents.{agent} must be a mapping")
        tools = entry.get("tools") or {}
        if isinstance(tools, list):  # shorthand: a plain list of granted tools
            tools = entry["tools"] = {str(t): None for t in tools}
        if not isinstance(tools, dict):
            raise PolicyError(f"agents.{agent}.tools must be a mapping or a list")
        for t, s in tools.items():
            if s not in (None, False) and not isinstance(s, dict):
                raise PolicyError(f"agents.{agent}.tools.{t} must be a mapping, null or false")
            if isinstance(s, dict) and s.get("min_decision") and s["min_decision"] not in DECISIONS:
                raise PolicyError(f"agents.{agent}.tools.{t}.min_decision must be one of {DECISIONS}")
        bad = {str(k).upper() for k in (entry.get("reveal") or [])} - set(SEAL_KINDS)
        if bad:
            raise PolicyError(f"agents.{agent}.reveal: unknown kind(s) {sorted(bad)}; known: {list(SEAL_KINDS)}")
    sealing = raw.get("sealing") or {}
    if not isinstance(sealing, dict):
        raise PolicyError("sealing must be a mapping")
    bad = {str(k).upper() for k in (sealing.get("kinds") or [])} - set(SEAL_KINDS)
    if bad:
        raise PolicyError(f"sealing.kinds: unknown kind(s) {sorted(bad)}; known: {list(SEAL_KINDS)}")
    rules = []
    seen = set()
    for i, r in enumerate(raw.get("rules") or []):
        if not isinstance(r, dict) or "id" not in r or "when" not in r:
            raise PolicyError(f"rules[{i}] needs 'id' and 'when'")
        if r["id"] in seen:
            raise PolicyError(f"duplicate rule id {r['id']}")
        seen.add(r["id"])
        unknown = set(r["when"]) - CONDITION_KEYS
        if unknown:
            raise PolicyError(f"rule {r['id']}: unknown condition(s) {sorted(unknown)}")
        for arg, ops in (r["when"].get("args") or {}).items():
            if isinstance(ops, dict) and set(ops) - ARG_OPS:
                raise PolicyError(f"rule {r['id']}: unknown operator(s) on '{arg}': {sorted(set(ops) - ARG_OPS)}")
        dec = r.get("decision")
        if dec is not None and dec not in DECISIONS:
            raise PolicyError(f"rule {r['id']}: decision must be one of {DECISIONS}")
        if dec is None and not r.get("risk"):
            raise PolicyError(f"rule {r['id']}: needs 'decision' or 'risk'")
        rules.append(
            Rule(
                id=str(r["id"]),
                description=str(r.get("description", r["id"])),
                when=dict(r["when"]),
                decision=dec,
                risk=float(r.get("risk", 0)),
                remediation=str(r.get("remediation", "")),
                enabled=bool(r.get("enabled", True)),
            )
        )
    return rules


def parse(text: str | bytes) -> Policy:
    raw = yaml.safe_load(text)
    rules = validate(raw)
    data = text.encode() if isinstance(text, str) else text
    return Policy(raw=raw, version=str(raw.get("version", "unversioned")),
                  digest=hashlib.sha256(data).hexdigest()[:16], rules=rules)  # fmt: skip


class PolicyStore:
    def __init__(self, path: Path, on_reload: Callable[[dict], None] | None = None) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._on_reload = on_reload
        self._mtime = -1
        self.history: list[dict] = []
        data = self.path.read_bytes()
        self.policy = parse(data)  # a broken policy at startup is fatal: never run without one
        self._mtime = self.path.stat().st_mtime_ns

    def current(self) -> Policy:
        try:
            mtime = self.path.stat().st_mtime_ns
        except OSError:
            return self.policy  # file briefly missing during an atomic replace: keep the last good policy
        if mtime != self._mtime:
            self.reload(mtime)
        return self.policy

    def reload(self, mtime: int | None = None) -> dict:
        with self._lock:
            mtime = mtime if mtime is not None else self.path.stat().st_mtime_ns
            if mtime == self._mtime and mtime is not None and self.history:
                return self.history[-1]
            old = self.policy
            try:
                new = parse(self.path.read_bytes())
                self.policy = new
                event = {"accepted": True, "old_version": old.version, "new_version": new.version,
                         "old_digest": old.digest, "new_digest": new.digest, "rules": len(new.rules)}  # fmt: skip
            except Exception as e:  # noqa: BLE001  (any bad edit must leave the running policy in place)
                event = {"accepted": False, "error": str(e)[:300], "kept_version": old.version,
                         "kept_digest": old.digest}  # fmt: skip
            self._mtime = mtime
            self.history.append(event)
            del self.history[:-50]
        if self._on_reload is not None:
            self._on_reload(event)
        return event
