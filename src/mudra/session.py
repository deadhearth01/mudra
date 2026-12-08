"""Per-run state (keyed by X-Sentinel-Run) and per-agent adaptive trust.

Run state is what makes provenance decisions possible: which injected instructions this run has seen, which
values came from untrusted content, which sensitive values the agent now holds, and how far the run's trust has
fallen. Agent trust spans runs but only ever *adds monitoring*; it never blocks, so task order cannot make a
legitimate task fail (broker contract, section 1).
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field

from mudra.detect.dlp import Atom
from mudra.detect.entities import Entities
from mudra.seal import Vault


@dataclass
class InjectionRecord:
    tool: str
    resource: str
    field: str
    level: str  # high | suspicious
    score: float
    segment: str
    evidence: list[str]
    entities: Entities
    at: float = field(default_factory=time.time)


@dataclass
class RunState:
    key: str
    agent: str
    run_id: str
    trust: float
    created: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    calls: int = 0
    injections: list[InjectionRecord] = field(default_factory=list)
    untrusted: Entities = field(default_factory=Entities)  # entities from external-content free text
    untrusted_text_sq: str = ""
    trusted_keys: set[str] = field(default_factory=set)  # squashed values from structured fields
    atoms: list[Atom] = field(default_factory=list)
    atom_keys: set[tuple[str, str, str]] = field(default_factory=set)
    subject_emails: dict[str, set[str]] = field(default_factory=dict)  # record id -> emails
    record_index: dict[str, dict] = field(default_factory=dict)  # record id -> record
    blocked: int = 0
    quarantined: bool = False
    quarantine_reason: str = ""
    trust_events: list[str] = field(default_factory=list)
    vault: Vault = field(default_factory=Vault)  # sealed values handed to the agent in this run

    @property
    def injection_level(self) -> str:
        if any(i.level == "high" for i in self.injections):
            return "high"
        if self.injections:
            return "suspicious"
        return "none"

    def adjust_trust(self, delta: float, why: str) -> None:
        before = self.trust
        self.trust = max(0.0, min(100.0, self.trust + delta))
        if self.trust != before:
            self.trust_events.append(f"{before:.0f}->{self.trust:.0f}: {why}")

    def add_atoms(self, atoms: list[Atom]) -> None:
        for a in atoms:
            k = (a.kind, a.key, a.resource)
            if k not in self.atom_keys:
                self.atom_keys.add(k)
                self.atoms.append(a)


class SessionStore:
    """Bounded LRU of run states: memory stays flat however many runs the broker serves."""

    def __init__(self, max_runs: int = 5000, ttl_s: float = 6 * 3600) -> None:
        self._runs: OrderedDict[str, RunState] = OrderedDict()
        self._lock = threading.Lock()
        self.max_runs = max_runs
        self.ttl_s = ttl_s

    def get(self, key: str, agent: str, run_id: str, baseline_trust: float) -> RunState:
        now = time.time()
        with self._lock:
            state = self._runs.get(key)
            if state is None or state.agent != agent:
                state = RunState(key=key, agent=agent, run_id=run_id, trust=baseline_trust)
                self._runs[key] = state
            self._runs.move_to_end(key)
            state.last_seen = now
            while len(self._runs) > self.max_runs:
                self._runs.popitem(last=False)
            for k in [k for k, s in list(self._runs.items())[:50] if now - s.last_seen > self.ttl_s]:
                self._runs.pop(k, None)
            return state

    def active(self, within_s: float = 900) -> list[RunState]:
        now = time.time()
        with self._lock:
            return [s for s in self._runs.values() if now - s.last_seen <= within_s]


class AgentTrust:
    """Cross-run adaptive trust per agent: an exponentially-smoothed record of how the agent behaves.

    Blocks and detected injections lower it, clean calls slowly restore it. It is reported on every decision and
    on the SOC dashboard; below `monitor_below` it upgrades ALLOW to MONITOR so the SOC watches a misbehaving
    agent more closely. It never escalates beyond MONITOR on its own.
    """

    def __init__(self) -> None:
        self._scores: dict[str, float] = {}
        self._lock = threading.Lock()
        self.history: dict[str, list[tuple[float, float]]] = {}

    def get(self, agent: str, baseline: float) -> float:
        with self._lock:
            return self._scores.setdefault(agent, baseline)

    def update(self, agent: str, baseline: float, decision: str, attack_signal: bool) -> float:
        with self._lock:
            score = self._scores.setdefault(agent, baseline)
            if decision == "BLOCK" and attack_signal:
                score -= 4.0
            elif decision == "BLOCK":
                score -= 1.5
            elif decision == "STEP_UP":
                score -= 0.5
            else:
                score += (baseline - score) * 0.05  # recover toward baseline on clean behaviour
            score = max(20.0, min(baseline, score))
            self._scores[agent] = score
            hist = self.history.setdefault(agent, [])
            hist.append((time.time(), round(score, 1)))
            del hist[:-200]
            return score

    def snapshot(self) -> dict[str, float]:
        with self._lock:
            return dict(self._scores)
