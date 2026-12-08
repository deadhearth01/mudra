"""Terminal views over the audit log: `mudra stats` (summary) and `mudra watch` (live).

Both read only the signed audit log, so they work on a live broker, on a copied log, or on evidence handed to a
reviewer, with no token and no network.
"""

from __future__ import annotations

import json
import time
from collections import Counter, defaultdict, deque
from pathlib import Path

from rich import box
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

LABEL = {"ALLOW": "Allowed", "MONITOR": "Allowed, watched", "STEP_UP": "Needs a human", "BLOCK": "Blocked"}
STYLE = {"ALLOW": "green", "MONITOR": "cyan", "STEP_UP": "yellow", "BLOCK": "bold red"}
ICON = {"ALLOW": "✔", "MONITOR": "◉", "STEP_UP": "✋", "BLOCK": "✖"}


def read_records(log: Path) -> list[dict]:
    out = []
    for line in log.read_text().splitlines():
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    return out


class Tally:
    def __init__(self) -> None:
        self.decisions: Counter = Counter()
        self.by_agent: dict[str, Counter] = defaultdict(Counter)
        self.human: Counter = Counter()
        self.reasons: Counter = Counter()
        self.sealed = 0
        self.released = 0
        self.seal_denied = 0
        self.parda_hits = 0
        self.parda_egress = 0
        self.kinds: Counter = Counter()
        self.injections = 0
        self.identity = 0
        self.latency: list[float] = []
        self.overhead: list[float] = []
        self.calls = 0
        self.runs: set[str] = set()

    def add(self, r: dict) -> None:
        if r.get("type") != "tool_call":
            return
        d = str(r.get("decision", ""))
        self.calls += 1
        self.decisions[d] += 1
        self.by_agent[str(r.get("agent", "?"))][d] += 1
        if r.get("run_id"):
            self.runs.add(str(r["run_id"]))
        if d == "STEP_UP":
            self.human["approved" if r.get("approved") else "denied"] += 1
        ids = [s.get("id", "") for s in r.get("signals") or []]
        if d in ("BLOCK", "STEP_UP"):
            floor = [s for s in r.get("signals") or [] if s.get("floor") == d]
            top = (floor or sorted(r.get("signals") or [], key=lambda s: -float(s.get("risk") or 0)) or [{}])[0]
            if top.get("id"):
                self.reasons[f"{top.get('id')} — {top.get('title', '')}"] += 1
        sealed = r.get("sealed") or []
        self.sealed += len(sealed)
        for s in sealed:
            self.kinds[s.get("kind", "?")] += 1
            if s.get("source") == "parda":
                self.parda_hits += 1
        self.released += len(r.get("unsealed") or [])
        self.seal_denied += sum(1 for i in ids if i == "seal.egress-denied")
        self.parda_egress += sum(1 for i in ids if i == "parda.pii-egress")
        if any(i.startswith("identity.") for i in ids):
            self.identity += 1
        if r.get("injection_findings"):
            self.injections += 1
        if r.get("latency_ms") is not None:
            self.latency.append(float(r["latency_ms"]))
        if r.get("broker_ms") is not None:
            self.overhead.append(float(r["broker_ms"]))


def _pct(vals: list[float], p: float) -> str:
    if not vals:
        return "-"
    s = sorted(vals)
    return f"{s[min(len(s) - 1, round(p / 100 * (len(s) - 1)))]:.1f} ms"


def decision_panel(t: Tally) -> Panel:
    row = Table.grid(expand=True, padding=(0, 2))
    for _ in range(4):
        row.add_column(justify="center")
    cells = []
    for d in ("ALLOW", "MONITOR", "STEP_UP", "BLOCK"):
        n = t.decisions.get(d, 0)
        share = f"{100 * n / t.calls:.0f}%" if t.calls else "-"
        cells.append(Text.assemble((f"{ICON[d]} {n}\n", STYLE[d] + " bold"), (f"{LABEL[d]}  {share}", "dim")))
    row.add_row(*cells)
    sub = Text.assemble(
        (f"{t.calls} tool calls · {len(t.runs)} runs   ", "dim"),
        ("human approver: ", "dim"), (f"{t.human.get('approved', 0)} approved", "green"), (" / ", "dim"),
        (f"{t.human.get('denied', 0)} denied", "red"), ("   identity refusals: ", "dim"), (str(t.identity), "bold"),
    )  # fmt: skip
    return Panel(Group(row, Text(""), sub), title="Decisions", box=box.ROUNDED)


def seal_panel(t: Tally) -> Panel:
    g = Table.grid(padding=(0, 2))
    g.add_column(style="dim")
    g.add_column()
    g.add_row("Sensitive values sealed", Text(str(t.sealed), "bold magenta"))
    g.add_row("Released into allowed flows", Text(str(t.released), "green"))
    g.add_row("Release refused (would leave org)", Text(str(t.seal_denied), "bold red"))
    if t.kinds:
        g.add_row("Kinds", ", ".join(f"{k.lower().replace('_', ' ')} {n}" for k, n in t.kinds.most_common()))
    g.add_row("parda engine finds (inbound)", Text(str(t.parda_hits), "magenta"))
    g.add_row("parda egress alerts", Text(str(t.parda_egress), "magenta"))
    return Panel(g, title="Sealed values · parda", box=box.ROUNDED)


def agents_table(t: Tally) -> Table:
    tb = Table(box=box.SIMPLE_HEAD, expand=True, title="By agent", title_justify="left")
    tb.add_column("Agent")
    for d in ("ALLOW", "MONITOR", "STEP_UP", "BLOCK"):
        tb.add_column(LABEL[d], justify="right", style=STYLE[d])
    for a, c in sorted(t.by_agent.items()):
        tb.add_row(a, *(str(c.get(d, 0)) for d in ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")))
    return tb


def reasons_table(t: Tally, n: int = 8) -> Table:
    tb = Table(box=box.SIMPLE_HEAD, expand=True, title="Why calls were stopped", title_justify="left")
    tb.add_column("Count", justify="right", style="bold")
    tb.add_column("Signal")
    for k, v in t.reasons.most_common(n):
        tb.add_row(str(v), k)
    if not t.reasons:
        tb.add_row("-", "nothing stopped yet")
    return tb


def perf_line(t: Tally) -> Text:
    return Text.assemble(("Latency seen by the agent  ", "dim"), (f"p50 {_pct(t.latency, 50)}  p99 {_pct(t.latency, 99)}",
                         "bold"), ("    Mudra's own share  ", "dim"),
                         (f"p50 {_pct(t.overhead, 50)}  p99 {_pct(t.overhead, 99)}", "bold"),
                         ("    calls with injected content  ", "dim"), (str(t.injections), "bold"))  # fmt: skip


def stats(log: Path, verify: bool = True, svg: Path | None = None) -> int:
    con = Console(record=svg is not None, width=110 if svg else None)
    t = Tally()
    for r in read_records(log):
        t.add(r)
    con.print(Text(f"Mudra · {log}", style="bold"))
    con.print(decision_panel(t))
    con.print(seal_panel(t))
    con.print(agents_table(t))
    con.print(reasons_table(t))
    con.print(perf_line(t))
    if verify:
        from mudra.audit import verify as verify_log

        res = verify_log(log, None, None, require_head=False)
        msg = (Text(f"Audit log intact: {res.records} records, hash chain + Ed25519 signatures valid", "green")
               if res.ok else Text(f"AUDIT LOG TAMPERED: {res.first()}", "bold red"))  # fmt: skip
        con.print(msg)
    if svg is not None:
        con.save_svg(str(svg), title="mudra stats")
    if verify:
        return 0 if res.ok else 1
    return 0


def event_line(r: dict) -> Text:
    d = str(r.get("decision", ""))
    ts = str(r.get("ts", ""))[11:19]
    reason = str(r.get("reason", ""))
    reason = reason.split(": ", 1)[-1] if ": " in reason else reason
    extras = []
    if r.get("sealed"):
        extras.append(f"sealed {len(r['sealed'])}")
    if r.get("unsealed"):
        extras.append(f"released {', '.join(u.get('handle', '') for u in r['unsealed'][:3])}")
    if r.get("injection_findings"):
        extras.append("injection removed")
    tail = f"  [{'; '.join(extras)}]" if extras else ""
    return Text.assemble(
        (f"{ts} ", "dim"), (f"{ICON.get(d, '?')} {LABEL.get(d, d):17}", STYLE.get(d, "")),
        (f"{str(r.get('agent', '')):9} ", "bold"), (f"{str(r.get('tool', '')):22} ", ""),
        (reason[:90], "dim"), (tail, "magenta"),
    )  # fmt: skip


def watch(log: Path, history: int = 15) -> None:
    con = Console()
    t = Tally()
    recent: deque = deque(maxlen=history)
    pos = 0

    def pull() -> None:
        nonlocal pos
        if not log.exists():
            return
        with log.open() as f:
            f.seek(pos)
            chunk = f.read()
            if not chunk.endswith("\n"):
                chunk = chunk[: chunk.rfind("\n") + 1]
            pos += len(chunk.encode())
        for line in chunk.splitlines():
            try:
                r = json.loads(line)
            except ValueError:
                continue
            t.add(r)
            if r.get("type") == "tool_call":
                recent.append(r)

    def view() -> Group:
        feed = Table(box=None, show_header=False, expand=True)
        feed.add_column()
        for r in reversed(recent):
            feed.add_row(event_line(r))
        if not recent:
            feed.add_row(Text("waiting for tool calls… (start an agent run against the broker)", "dim"))
        return Group(Text(f"Mudra live · {log}   (Ctrl+C to exit)", style="bold"), decision_panel(t), seal_panel(t),
                     Panel(feed, title="Latest decisions", box=box.ROUNDED), perf_line(t))  # fmt: skip

    with Live(view(), console=con, refresh_per_second=4, screen=False) as live:
        try:
            while True:
                pull()
                live.update(view())
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
