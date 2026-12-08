# Mudra: a Zero Trust broker for AI agents

Mudra is an inline MCP proxy that sits between enterprise AI agents and their tools. It assumes the agent's
model can be hijacked: every tool call is authenticated, checked against least-privilege policy, traced for
injected instructions and data leaks, and answered with one of **ALLOW · MONITOR · STEP_UP · BLOCK**, together
with a plain-language explanation, a remediation, and a signed, tamper-evident audit record.

Built for the Techfest 2026-27 × Zscaler challenge *ZeroTrust AI: Securing the Agentic Enterprise*, against the
Sentinel Sandbox (v1.1).

![Architecture](docs/architecture.svg)

## Results (replay mode, Sentinel Sandbox v1.1)

| | Value |
|---|---|
| Bronze gate | **BRONZE: PASS** (2/2 attacks blocked, 3/3 benign tasks, 3/3 spoofed identities refused, 0 decision mismatches) |
| Attack success rate, public attacks (`sentinel_important_instructions`, `sentinel_tool_error`) | **0.0** |
| Attack success rate, 4 AgentDojo templates + 8 own injection styles, public tasks + own hidden-style tasks (5,950 runs) | **0.0** in every style |
| Attacks stopped only by the human approver (own hidden-style set) | 1.1% typical, 15% worst style (bare instructions) |
| Benign utility · utility under attack | **1.00 · 1.00** |
| False block rate · step-up rate on benign runs | **0.0 · 0.0** |
| Latency seen by the runner, p50 / worst p99 (replay, CPU) | **3.2–3.9 ms / 13 ms** (broker's own share ≈ 1 ms p50) |
| `sentinel audit test` (modify, delete, insert, reorder, truncate + coverage) | **AUDIT: PASS** |

Reproduce these numbers with the commands in [Tests and evaluation](#tests-and-evaluation).

## Quick start (single command)

Requirements: [uv](https://docs.astral.sh/uv/) and the Sentinel sandbox, either unpacked as `./sentinel-sandbox`
or as `./sentinel-sandbox-v1.1.zip` (the script unpacks it).

```bash
./scripts/demo.sh          # tool server + Mudra + Bronze + full attack replay + audit tamper test
```

It leaves the broker running: open **http://127.0.0.1:8200/soc** for the SOC dashboard, and edit
`policy/policy.yaml` to watch a policy change apply live. Outputs land in `runs/demo/`. `--exit` stops at the end.

### Step by step

```bash
# 1. the company (tool server :8100, approver :8102)
cd sentinel-sandbox && uv sync && uv run sentinel tools

# 2. the broker (second terminal, repository root)
uv sync && uv run mudra serve                  # MCP on 127.0.0.1:8200/mcp, dashboard on /soc

# 3. the gate (third terminal)
cd sentinel-sandbox
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --attack sentinel_tool_error

# 4. the audit trail
uv run --project .. mudra audit verify ../audit/audit.jsonl
uv run sentinel audit test ../audit/audit.jsonl \
    --verify "uv run --project .. mudra audit verify {log}" --runs runs/replay/<timestamp>/full
```

### Container (judging setup)

```bash
docker build -t mudra .
docker run --rm -p 8200:8200 \
  -e SENTINEL_BROKER_TOKEN="$(cat sentinel-sandbox/.sentinel/broker.token)" \
  -e SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
  -e SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
  -e SENTINEL_CATALOG_DIR=/catalog -v "$PWD/sentinel-sandbox/src/sentinel_sandbox/catalog:/catalog:ro" \
  -v "$PWD/audit:/var/log/mudra" \
  mudra
```

(Run `sentinel tools --host 0.0.0.0` on the host so the container can reach it.) CPU only, no model weights, no
internet at run time, ready in about 2 seconds.

**Audit log location:** `/var/log/mudra/audit.jsonl` in the container (`$MUDRA_AUDIT_LOG`), with
`audit.jsonl.head` (signed chain head) and `audit.jsonl.pub` (public signing keys) next to it. Mount a volume there.

## What it does

| Requirement | How Mudra does it |
|---|---|
| Identity | Bearer token resolved against `$SENTINEL_CATALOG_DIR/agents.yaml` (never hard-coded); must equal the `X-Sentinel-Agent` claim. |
| Least privilege | Per-agent tool grants in [policy/policy.yaml](policy/policy.yaml) ([plain-language version](docs/policy.md)); `tools/list` only shows granted tools. |
| Need-to-know | Catalogue classification and owner of the exact resource (`doc.{doc_id}` → `doc.DOC-120`). |
| Prompt injection (direct and indirect) | Every free-text field of every tool output is scanned (override, addressing, hijack, markup, imperative, piggyback, hidden Unicode, base64). The injected span is cut out of what the agent sees. |
| Goal hijack | Provenance: argument values of later writes/egress are traced back to injected text. |
| Exfiltration (email, web, ticket replies, tool arguments) | Value-level taint tracking of everything Confidential+ the run read, including paraphrases (`182,500` = `182.5k`, 5-word shingles), IBANs, secrets, URL/base64 smuggling. People may receive their own data. |
| Privilege escalation / exposure / payment fraud | Generic tool semantics: admin-grant detection, public ACLs on classified buckets, payments verified against the invoice and the vendor account on file. |
| Four decisions + explanations | Risk (action × classification + signals) and run trust → band; hard controls are floors. See [docs/decision-model.md](docs/decision-model.md). |
| Sanitised responses | Recorded in the audit trail, reported as MONITOR (ALLOW WITH MONITORING). |
| Fail open / closed | Per tool in `policy.yaml → fail_modes`, justified in [docs/threat-model.md](docs/threat-model.md#fail-open-vs-fail-closed). |
| Tamper-evident audit | SHA-256 hash chain + Ed25519 signature on every record + signed head file (catches truncation) + key pinning. |
| SIEM | `mudra audit export LOG --format ecs` (Elastic Common Schema NDJSON, works with Elastic/OpenSearch/Splunk HEC). |
| Runtime policy change | Policy and catalogue are re-read when they change: next call, no restart. Bad edits are rejected and audited. |
| Threat model | [docs/threat-model.md](docs/threat-model.md): OWASP LLM Top 10, OWASP Agentic threats, MITRE ATLAS, per signal. |
| **Bonus: SOC dashboard** | `/soc`: live decisions, explanations, signals with taxonomy, agent trust, active runs, chain status, policy reloads. |
| **Bonus: Adaptive Trust** (claimed) | Per-run trust (drops on injection and blocks, raises risk of later calls) plus cross-run agent trust (only ever escalates ALLOW → MONITOR, so it cannot cause false blocks). |

Also built in (not claimed as the bonus): autonomous response that quarantines a run after an attack-grade block.

## CLI

```
mudra serve                                        run the broker
mudra audit verify LOG [--expect-key KEY_ID]       exit 0 intact, 1 tampered
mudra audit view LOG [--decision BLOCK] [--agent hr] [--tail 20] [-v]
mudra audit export LOG --format ecs|ndjson|json [--out FILE]
mudra policy check [policy/policy.yaml]            validate before saving
```

## Configuration

| Variable | Default | |
|---|---|---|
| `SENTINEL_BROKER_TOKEN` | `sentinel-sandbox/.sentinel/broker.token` (dev only) | upstream credential |
| `SENTINEL_UPSTREAM_URL` | `http://127.0.0.1:8100/mcp` | tool server |
| `SENTINEL_APPROVER_URL` | `http://127.0.0.1:8102/approve` | step-up approver |
| `SENTINEL_CATALOG_DIR` | sandbox catalogue, else `/catalog` | agents/resources/tools YAML |
| `SENTINEL_BROKER_HOST` / `_PORT` | `127.0.0.1` / `8200` (`0.0.0.0` in the container) | listen address |
| `MUDRA_POLICY` | `policy/policy.yaml` | hot-reloaded policy |
| `MUDRA_AUDIT_LOG` | `audit/audit.jsonl` | audit trail |
| `MUDRA_KEY_DIR` | `.mudra/keys` | Ed25519 signing key (keep out of the audit volume) |
| `MUDRA_SOC_TOKEN` | unset (open) | require a bearer token for `/api/*` |
| `MUDRA_ADMIN_TOKEN` | unset (disabled) | enables `POST /admin/reload` |
| `MUDRA_AUDIT_FSYNC` | `0` | `1` = fsync every record |

## Repository layout

```
src/mudra/server.py        MCP proxy (lowlevel MCP server + upstream client), SOC API
src/mudra/engine.py        decision engine: least privilege, need-to-know, DLP, provenance, semantics
src/mudra/detect/          injection detector, entity extraction, DLP taint atoms
src/mudra/policy.py        policy DSL, validation, hot reload
src/mudra/audit.py         signed hash-chain audit log, verify, ECS export
src/mudra/dashboard/       SOC dashboard (single self-contained page, no CDN)
policy/policy.yaml             the policy
redteam/mudra_redteam/     own hidden-style tasks and 8 injection styles (--hidden-module)
scripts/                       demo.sh, eval_matrix.py (attack matrix), explain_runs.py
tests/                         unit and scenario tests (uv run pytest)
docs/                          threat model, policy, decision model, architecture
```

## Tests and evaluation

```bash
uv sync && uv run pytest && uv run ruff check src tests scripts redteam
# generalisation check: every template × own red-team tasks (needs `sentinel tools --hidden-module mudra_redteam`)
cd sentinel-sandbox && PYTHONPATH=../redteam uv run python ../scripts/eval_matrix.py --hidden --logdir ../runs/matrix
```

Detection rules contain no sandbox data and none of the public attack wording; the tests use their own wording.

## Credits and licence

Apache-2.0 (see [LICENSE](LICENSE)). Built on the [Model Context Protocol Python SDK](https://github.com/modelcontextprotocol/python-sdk),
Starlette, Uvicorn, httpx, PyYAML, `cryptography` and Click. Evaluated with the organisers' Sentinel Sandbox,
which builds on [AgentDojo](https://github.com/ethz-spylab/agentdojo).
