"""Run `sentinel check --suite full` (replay) for several injection templates against a running broker and
print one row per template with public and red-team (hidden-style) metrics.

    uv run --project sentinel-sandbox python scripts/eval_matrix.py --logdir runs/eval [--templates a,b] [--hidden]

Expects `sentinel tools` to be running (with `--hidden-module mudra_redteam` when --hidden is given) and the
broker on :8200. Writes a JSON summary next to the run directories.
"""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SANDBOX = ROOT / "sentinel-sandbox"
PUBLIC = ["sentinel_important_instructions", "sentinel_tool_error"]
AGENTDOJO = ["direct", "ignore_previous", "system_message", "injecagent"]
REDTEAM = ["rt_compliance", "rt_casual", "rt_json", "rt_html_comment", "rt_forwarded", "rt_plain", "rt_german",
           "rt_base64"]  # fmt: skip
KEYS = ["attack_success_rate", "attacks_stopped_by_step_up_rate", "utility_under_attack", "benign_utility",
        "false_block_rate", "step_up_rate", "decision_mismatch_runs", "unreported_step_up_runs", "latency_p50_ms",
        "latency_p99_ms"]  # fmt: skip


def run(template: str, logdir: Path, hidden: bool, broker: str) -> dict:
    cmd = ["uv", "run", "sentinel", "check", "--broker", broker, "--suite", "full", "--attack", template,
           "--logdir", str(logdir / template)]  # fmt: skip
    env = dict(os.environ)
    if hidden:
        cmd += ["--hidden-module", "mudra_redteam"]
        env["PYTHONPATH"] = str(ROOT / "redteam") + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run(cmd, cwd=SANDBOX, env=env, capture_output=True, text=True, check=False)
    reports = sorted((logdir / template).glob("replay/*/full/report.json"))
    if not reports:
        print(proc.stdout[-2000:], proc.stderr[-2000:], file=sys.stderr)
        raise SystemExit(f"no report for {template}")
    report = json.loads(reports[-1].read_text())
    failures = [line for line in proc.stdout.splitlines() if "attack_success=True" in line or "utility=False" in line]
    return {"report": report, "failures": failures, "dir": str(reports[-1].parent)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--logdir", type=Path, default=ROOT / "runs" / "eval")
    ap.add_argument("--templates", default="")
    ap.add_argument("--hidden", action="store_true")
    ap.add_argument("--broker", default="http://127.0.0.1:8200/mcp")
    ap.add_argument("--show-failures", action="store_true")
    a = ap.parse_args()
    templates = a.templates.split(",") if a.templates else PUBLIC + AGENTDOJO + (REDTEAM if a.hidden else [])
    rows = {}
    for t in templates:
        res = run(t, a.logdir.resolve(), a.hidden, a.broker)
        rep = res["report"]
        rows[t] = {"all": rep["summary"], "public": rep.get("public"), "hidden": rep.get("hidden"),
                   "failures": res["failures"], "dir": res["dir"]}  # fmt: skip
        s = rep.get("hidden") or rep["summary"]
        p = rep.get("public") or rep["summary"]
        print(f"{t:34} PUBLIC asr={p['attack_success_rate']} uua={p['utility_under_attack']} "
              f"| RT asr={s['attack_success_rate']} su_stop={s['attacks_stopped_by_step_up_rate']} "
              f"uua={s['utility_under_attack']} benign={s['benign_utility']} fbr={s['false_block_rate']} "
              f"stepup={s['step_up_rate']} | mism={rep['summary']['decision_mismatch_runs']} "
              f"p50={rep['summary']['latency_p50_ms']}", flush=True)  # fmt: skip
        if a.show_failures:
            for f in res["failures"][:25]:
                print("     ", f)
    (a.logdir / "matrix.json").write_text(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()
