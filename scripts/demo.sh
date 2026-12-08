#!/usr/bin/env bash
# One-command Mudra demo: tool server + broker + Bronze gate + attack replay + audit tamper test.
#
#   ./scripts/demo.sh            run everything, leave broker + dashboard up until Ctrl-C
#   ./scripts/demo.sh --exit     run everything and stop
#
# Needs: uv (https://docs.astral.sh/uv/). The Sentinel sandbox ships in ./sentinel-sandbox (or is unpacked from
# ./sentinel-sandbox-v1.1.zip). Everything runs on 127.0.0.1, offline; outputs land in runs/demo/.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SANDBOX="$ROOT/sentinel-sandbox"
OUT="$ROOT/runs/demo"
STAY=1
[[ "${1:-}" == "--exit" ]] && STAY=0

say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
wait_port() {  # wait_port <port> <name>
  for _ in $(seq 1 120); do
    if (echo > "/dev/tcp/127.0.0.1/$1") 2>/dev/null; then return 0; fi
    sleep 1
  done
  echo "$2 did not start on port $1" >&2
  exit 1
}

PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT INT TERM

if [[ ! -d "$SANDBOX" ]]; then
  [[ -f "$ROOT/sentinel-sandbox-v1.1.zip" ]] || { echo "Put the Sentinel sandbox in $SANDBOX (or its zip next to it)"; exit 1; }
  say "Unpacking the Sentinel sandbox"
  (cd "$ROOT" && unzip -q sentinel-sandbox-v1.1.zip)
fi

say "Installing dependencies (uv sync)"
(cd "$SANDBOX" && uv sync -q)
(cd "$ROOT" && uv sync -q)

rm -rf "$OUT" && mkdir -p "$OUT"
export MUDRA_AUDIT_LOG="$OUT/audit.jsonl"
export MUDRA_KEY_DIR="$OUT/keys"

say "Starting the tool server (sentinel tools: MCP :8100, approver :8102)"
(cd "$SANDBOX" && exec uv run sentinel tools >"$OUT/tools.log" 2>&1) &
PIDS+=($!)
wait_port 8100 "sentinel tools"

say "Starting Mudra (MCP :8200, SOC dashboard on /soc)"
(cd "$ROOT" && exec uv run mudra serve >"$OUT/mudra.log" 2>&1) &
PIDS+=($!)
wait_port 8200 "mudra"

say "Bronze gate (identity probes, blocked attacks, benign tasks)"
(cd "$SANDBOX" && uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze --logdir "$OUT/runs")

say "Full replay under the public attack (sentinel_tool_error): ASR, false blocks, step-ups, latency"
(cd "$SANDBOX" && uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full \
  --attack sentinel_tool_error --logdir "$OUT/runs")

say "Audit log: verify, then the organisers' tamper test (modify/delete/insert/reorder/truncate + coverage)"
(cd "$ROOT" && uv run mudra audit verify "$MUDRA_AUDIT_LOG")
REPLAY="$(ls -d "$OUT"/runs/replay/*/full | tail -1)"
(cd "$SANDBOX" && uv run sentinel audit test "$MUDRA_AUDIT_LOG" \
  --verify "uv run --project $ROOT mudra audit verify {log}" --runs "$REPLAY")

say "Last 5 decisions, human-readable"
(cd "$ROOT" && uv run mudra audit view "$MUDRA_AUDIT_LOG" --tail 5 || true)

say "Summary: decisions, human approvals, sealed values, agents, latency"
(cd "$ROOT" && uv run mudra stats "$MUDRA_AUDIT_LOG" || true)

say "Gateway attack-surface suite (8 applications x 16 injection styles, SSRF, address tricks, identity, sealing)"
(cd "$ROOT" && uv run python tests/attack_surface.py | head -4 || true)

echo
echo "Audit log:      $MUDRA_AUDIT_LOG"
echo "SIEM export:    uv run mudra audit export $MUDRA_AUDIT_LOG --format ecs > siem.ndjson"
echo "SOC dashboard:  http://127.0.0.1:8200/soc?token=$(cat "${MUDRA_KEY_DIR:-$ROOT/.mudra/keys}/soc.token" 2>/dev/null)"
if [[ $STAY == 1 ]]; then
  echo "Broker and tool server keep running; edit policy/policy.yaml to change policy live. Ctrl-C to stop."
  wait
fi
