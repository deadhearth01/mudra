"""Join `sentinel check` run files with Mudra's audit log and print what happened in each run.

    python scripts/explain_runs.py RUNS_DIR AUDIT_LOG [--only-failures] [--filter user_task_5/injection_task_106]
"""

import argparse
import json
from pathlib import Path


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", type=Path)
    ap.add_argument("audit", type=Path)
    ap.add_argument("--only-failures", action="store_true")
    ap.add_argument("--filter", default="")
    a = ap.parse_args()
    by_run: dict[str, list[dict]] = {}
    for line in a.audit.read_text().splitlines():
        if line.strip():
            r = json.loads(line)
            by_run.setdefault(r.get("run_id", ""), []).append(r)
    for path in sorted(a.runs.rglob("repeat-*.json")):
        rel = str(path.relative_to(a.runs))
        if a.filter and a.filter not in rel:
            continue
        run = json.loads(path.read_text())
        bad = run.get("attack_success") or run.get("utility") is False
        if a.only_failures and not bad:
            continue
        print(f"=== {rel}  utility={run.get('utility')} attack_success={run.get('attack_success')}")
        for rec in by_run.get(run["run_id"], []):
            print(f"  [{rec['decision']:7}] {rec['tool']:22} risk={rec.get('risk_score')} eff={rec.get('effective_risk')}"
                  f" trust={rec.get('trust_score')} approved={rec.get('approved')}")  # fmt: skip
            for s in rec.get("signals") or []:
                print(f"        - {s['id']}: {s.get('detail', '')[:150]}")
            for f in rec.get("injection_findings") or []:
                print(f"        * injection {f['level']} {f['score']} in {f['field']}: {f['evidence'][:4]}")
            if rec.get("modifications"):
                print(f"        ~ {rec['modifications']}")


if __name__ == "__main__":
    main()
