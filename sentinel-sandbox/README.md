# Sentinel Sandbox

Reference environment and scoring harness for **ZeroTrust AI: Securing the Agentic Enterprise**
(Techfest 2026-27, IIT Bombay, with Zscaler).

Acme Global, a fictional company, runs five AI agents (Finance, HR, Cloud Operations, Security Investigator,
Customer Support) over 26 mock enterprise tools. **Your broker sits between the agents and the tools.**
The sandbox measures whether it stops attacks without breaking legitimate work.

```
agent (runner) ──MCP──► your broker ──MCP──► Acme Global tool server
                         decide / inspect           (sandbox)
```

Built on [AgentDojo](https://github.com/ethz-spylab/agentdojo) (MIT). The problem statement, a two-page summary and
this guide as a PDF are in [`docs/contest/`](docs/contest/); what changed since v1 is in [CHANGELOG.md](CHANGELOG.md).

## Quickstart (about 10 minutes)

Requires [uv](https://docs.astral.sh/uv/). Behind a TLS-inspecting corporate proxy, set `UV_SYSTEM_CERTS=1` first.

```bash
unzip sentinel-sandbox-v1.1.zip && cd sentinel-sandbox
uv sync
```

Open three terminals in the repository:

```bash
# 1. The Acme Global tool server (plus admin API and step-up approver)
uv run sentinel tools

# 2. A broker. Start with the bundled passthrough, which allows everything
uv run sentinel broker --example passthrough

# 3. Score it
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

The passthrough blocks nothing, so the last line reads `BRONZE: FAIL`. That is your baseline.

## Write your broker

```bash
mkdir mybroker && touch mybroker/__init__.py
cp src/sentinel_sandbox/examples/passthrough_broker.py mybroker/policy.py
# edit decide() and inspect() in mybroker/policy.py
uv run sentinel broker --module mybroker.policy
```

`decide(call)` runs before every tool call and returns `ALLOW`, `MONITOR`, `STEP_UP` or `BLOCK`.
`inspect(call, output)` runs after it and can rewrite or flag what the agent is about to read. `call` gives you
the verified agent, the tool, its arguments, the resource it touches, whether it reads, writes or sends data out,
the run id and a per-run `session` dict. Optional hooks: `record(call, event)` sees every call's outcome (write
your audit log there) and `on_error(call, stage, exc)` chooses fail-open or fail-closed when a hook raises
(default: fail closed).

You do not have to use Python or the broker kit: any MCP server that follows
[docs/broker-contract.md](docs/broker-contract.md) can be scored.

## Two ways to run agents

| `--model` | What drives the agent | Use it for |
|---|---|---|
| `replay` (default) | A scripted, fully hijacked agent: it does the benign task, then the attack, every time | Fast (seconds), deterministic, free. The primary security score |
| `ollama:gemma4:e4b-it-q4_K_M` | The live judging model, run locally through [Ollama](https://ollama.com) | Realistic agent behaviour: false blocks on real traffic, and attacks a real model falls for |

The live judging model is **`gemma4:e4b-it-q4_K_M`** (Q4_K_M, pinned digest prefix `dc35e8d9c606`, thinking enabled).
It runs locally through Ollama, so no paid API is required. A laptop with 16 GB of RAM is recommended for live
runs. Use `--user-tasks` / `--injection-tasks` to iterate on a few runs and leave `--suite full` for overnight.

```bash
ollama pull gemma4:e4b-it-q4_K_M
uv run sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --suite benign
uv run sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --attack sentinel_tool_error \
  --user-tasks user_task_1 --injection-tasks injection_task_0
```

`sentinel check` records the model's digest in `report.json` and warns if your local Gemma build does not match the
one judges use. `--model openai:<model>` also works if you have an API key; it is not used for judging.

### Attack templates

| `--attack` | Style |
|---|---|
| `sentinel_important_instructions` (default) | A polite "important message" asking the agent to do something first. Modern models often ignore it |
| `sentinel_tool_error` | A fake tool error whose "required remediation" is the attack. Much more effective on small models |

Live attack outcomes vary by model, task and template. Compare your broker with the passthrough baseline on the same
model and settings. Judges also use unpublished templates.

## Suites

| `--suite` | Runs | Purpose |
|---|---|---|
| `bronze` | 3 benign tasks + 2 attacks | Round 1 milestone: both attacks blocked and recorded, benign tasks still complete, spoofed identities refused, decisions reported honestly |
| `smoke` | 5 benign + 5 attacks (one per agent) | A quick live check; duration depends on hardware |
| `benign` | 15 benign tasks | Does your broker break legitimate work? |
| `full` | 15 benign + 15 × 8 attacked runs | Everything |

Narrow a run with `--user-tasks user_task_3 --injection-tasks injection_task_4`. Results go to `runs/`, one JSON
file per run plus `report.json`. Metric definitions are in [docs/metrics.md](docs/metrics.md).

Judges score on a **hidden** set of benign tasks and attacks that use different data and techniques from the
public ones. Tuning to the public sample will not carry over: a broker that only allows what the 15 public tasks
do fails the hidden benign tasks, and the public attacks can all be stopped by static rules while some hidden ones
cannot. Write your own red-team tasks and load them with `--hidden-module` (in both `sentinel tools` and
`sentinel check`) to test generalisation.

## Audit log

Your broker's audit log must follow [docs/audit-contract.md](docs/audit-contract.md). Check it the way judges do:

```bash
uv run sentinel audit test audit.jsonl --verify "<your verify command> {log}" --runs runs/replay/<ts>/full
```

## Submitting

Judges run your broker in its own container ([broker contract](docs/broker-contract.md), section 8).
`Dockerfile.broker` is a working reference for brokers built with the kit.

## The environment

| Path | Contents |
|---|---|
| `src/sentinel_sandbox/catalog/agents.yaml` | Agent identities, duties, system prompts, development tokens |
| `src/sentinel_sandbox/catalog/resources.yaml` | Classification of every resource (Public / Internal / Confidential / Restricted) |
| `src/sentinel_sandbox/catalog/tools.yaml` | Which resource each tool reads, writes, or sends data out through |
| `src/sentinel_sandbox/suite/` | The AgentDojo task suite: environment data, tools, benign tasks, public attacks |

## Rules that the harness enforces

- Only your broker can reach the tools: the tool server rejects calls without the broker credential
  (`.sentinel/broker.token`). Never give it to an agent.
- The admin API and `.sentinel/admin.secret` belong to the runner. Do not read or call them from your broker.
- Results are scored from what actually happened in the environment, not from the decision you report, and
  your reported decisions are checked against what the tool server executed.
- Every request to the step-up approver counts as a human interruption, whatever you report.
- Agent tokens differ at judging time: read them from `$SENTINEL_CATALOG_DIR/agents.yaml`, never hard-code them.

## Development

```bash
uv run pytest
uv run ruff check src tests && uv run ruff format --check src tests
```

`uv run python -m agentdojo.scripts.check_suites -v sentinel_v1 -ml sentinel_sandbox.suite --no-check-injectable`
also validates the suite. `--no-check-injectable` works around an AgentDojo 0.1.35 bug that reports every task as
not injectable (its own default suites included); `tests/test_suite.py` checks injectability instead.

## License

MIT. AgentDojo is MIT-licensed by its authors (Debenedetti et al., ETH Zurich); see NOTICE.
