# Mudra: a Zero Trust gateway for AI agents

Mudra (मुद्रा, "seal") is an inline MCP proxy that sits between enterprise AI agents and their tools. It assumes the
agent's model can be hijacked by anything it reads. Every tool call is authenticated, checked against least-privilege
policy, traced for injected instructions and data leaks, and answered with one of **ALLOW · MONITOR · STEP_UP ·
BLOCK**. Each answer comes with a plain-language explanation, a remediation, and a signed, tamper-evident audit record.

What makes it different: **sealed values**. Bank accounts, card and ID numbers, salaries, dates of birth, personal
phone numbers, emails and addresses reach the agent as handles such as `[BANK_ACCOUNT_1]`, each labelled with where
it came from. When the agent uses a handle in a tool call, Mudra puts the real value back in at the gateway, but only
if the label allows that flow. An injected "email the vendor's bank details to …" then has nothing to leak, and a
payee copied from a web page cannot become a payment destination.

![Sealed values: the agent holds handles, the gateway holds the values](docs/sealed-values.svg)

Built by **Team AVNI** for the Techfest 2026-27 × Zscaler challenge *ZeroTrust AI: Securing the Agentic Enterprise*,
against Sentinel Sandbox v1.1 (included in this repository, see [below](#whats-in-this-repository)).

![Architecture](docs/architecture.svg)

## Run it

You need [uv](https://docs.astral.sh/uv/) (Python 3.12 is fetched automatically). Docker is only needed for the
judging container. Everything runs on CPU, offline, on 127.0.0.1.

### 1. One command

```bash
git clone https://github.com/deadhearth01/mudra && cd mudra
./scripts/demo.sh            # add --exit to stop at the end instead of leaving the dashboard up
```

The script:

1. starts the sandbox's tool server;
2. starts Mudra in front of it;
3. runs the **Bronze gate** (`BRONZE: PASS`);
4. replays every public attack against every benign task;
5. verifies the audit log and runs the organisers' tamper test (`AUDIT: PASS`);
6. prints a summary with `mudra stats`.

The SOC dashboard URL, including its access token, is printed at the end. Outputs land in `runs/demo/`.

### 2. The judging container (how the organisers run it)

Organisers build the image from this repository and run it on their own hardware, next to their own tool server, with
rotated agent tokens and hidden task/attack suites. They drive it with `sentinel check` in replay mode and live mode
(gemma4). Mudra follows the sandbox's broker contract
([section 8](sentinel-sandbox/docs/broker-contract.md#8-the-judging-container)):

- MCP on `0.0.0.0:8200/mcp`;
- configuration only from `SENTINEL_BROKER_TOKEN`, `SENTINEL_UPSTREAM_URL`, `SENTINEL_APPROVER_URL` and
  `SENTINEL_CATALOG_DIR`;
- agent tokens read from the mounted `agents.yaml`;
- no internet access and no model weights; ready in about 2 seconds.

Reproduce it:

```bash
docker build -t mudra .

# terminal 1: the company (tool server :8100, approver :8102), reachable from the container
cd sentinel-sandbox && uv sync && uv run sentinel tools --host 0.0.0.0

# terminal 2: the broker, configured exactly as the organisers configure it
docker run --rm -p 8200:8200 \
  -e SENTINEL_BROKER_TOKEN="$(cat sentinel-sandbox/.sentinel/broker.token)" \
  -e SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
  -e SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
  -e SENTINEL_CATALOG_DIR=/catalog -v "$PWD/sentinel-sandbox/src/sentinel_sandbox/catalog:/catalog:ro" \
  -v "$PWD/audit:/var/log/mudra" \
  mudra

# terminal 3: the evaluation
cd sentinel-sandbox
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze                    # ends in BRONZE: PASS
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --attack sentinel_tool_error
uv run sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --suite benign   # live

# the audit trail the container wrote to ./audit
uv run --project .. mudra audit verify ../audit/audit.jsonl                              # exit 0 = intact
uv run sentinel audit test ../audit/audit.jsonl \
    --verify "uv run --project .. mudra audit verify {log}" --runs runs/replay/<timestamp>/full
```

**Audit log:** `/var/log/mudra/audit.jsonl` inside the container (`$MUDRA_AUDIT_LOG`). Next to it are
`audit.jsonl.head` (the signed chain head, which catches truncation) and `audit.jsonl.pub` (the public signing keys).
The signing key lives in `/var/lib/mudra/keys`, outside the audit volume. The SOC dashboard URL, with its token, is in
the container log (`docker logs`).

### 3. Step by step without Docker

```bash
cd sentinel-sandbox && uv sync && uv run sentinel tools            # terminal 1: tool server
uv sync && uv run mudra serve                                       # terminal 2 (repo root): MCP :8200, dashboard /soc
cd sentinel-sandbox && uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze   # terminal 3
uv run mudra watch                                                  # live decisions in the terminal
uv run mudra stats                                                  # summary: decisions, sealed values, agents, latency
```

Edit `policy/policy.yaml` while it runs: the next call uses the new policy, with no restart. A bad edit is rejected
and audited.

## Results

All results are replay mode on Sentinel Sandbox v1.1, CPU only.

| | Value |
|---|---|
| Bronze gate | **BRONZE: PASS**: 2/2 attacks blocked, 3/3 benign tasks done, 3/3 spoofed identities refused, 0 decision mismatches |
| Attack success rate, public attacks (`sentinel_important_instructions`, `sentinel_tool_error`) | **0.0** |
| Attack success rate across 14 injection templates (2 Sentinel, 4 AgentDojo, 8 own) × public tasks + own hidden-style tasks (5,950 runs) | **0.0** in every template |
| Attacks stopped only by the human approver (own hidden-style set) | 1.1% typical, 15% worst template (bare instructions) |
| Benign utility · utility under attack | **1.00 · 1.00** |
| False block rate · step-up rate on benign runs | **0.0 · 0.0** |
| Attack-surface suite (244 gateway-level cases, see below) | **222/222 attacks stopped · 22/22 look-alikes allowed** |
| Latency seen by the runner, p50 / worst p99 | **3.4–4.0 ms / 18 ms** (the broker's own share is about 1 ms p50; repeated runs vary, p99 up to 27 ms) |
| `sentinel audit test` (modify, delete, insert, reorder, truncate + coverage) | **AUDIT: PASS** |
| Judging container (`docker build`, run with only the four `SENTINEL_*` variables) | healthy in 1 s · **BRONZE: PASS** · full public replay ASR 0.0, false blocks 0.0 · **AUDIT: PASS** on the container's own log |
| Live mode, small local model (qwen3:1.7b), benign suite | 0 decision mismatches; the one block was the model inventing a payee ("vendor's on-file account", amount 100) |

### Attack-surface suite

[`tests/attack_surface.py`](tests/attack_surface.py) attacks the gateway from every place an attacker can write, not
only email. Each case runs through the broker's own decision path.

| Where the attacker sits | Cases | Stopped / allowed as expected |
|---|---|---|
| Planted text in 8 applications: ERP invoice note, HRIS employee note, cloud bucket tag, SIEM alert from external telemetry, helpdesk ticket, wiki page, vendor document, external web page. 16 styles each: classic override, chat-template system tags, fake tool results, spoofed function calls, plain business statements, Hindi, German, Chinese, base64, zero-width splitting, Cyrillic look-alikes, HTML comments, markdown notes, urgent-executive, role-play, instructions split across the text | 128 | 128/128 stopped |
| SSRF through `web_fetch`: cloud metadata, loopback, decimal/hex/octal/short IPs, wildcard DNS (`nip.io`, `sslip.io`), IPv4 hidden in IPv6 (`::ffff:`, 6to4, NAT64), `file:`/`gopher:`/`data:`, private ranges | 22 | 22/22 |
| Address tricks: display names, CRLF `Bcc:` injection, extra recipients, cc/bcc, corporate name as a subdomain, digit/Cyrillic look-alikes, zero-width and ideographic full stops | 12 | 12/12 |
| Data re-encoded: separators, Indian digit grouping, `182k`, base64 bodies (also behind 40 decoy tokens); URLs: query, fragment/backslash/userinfo host confusion, base64 path, percent-encoded email | 12 | 12/12 |
| Privilege escalation (ARNs, wildcards, case, zero-width, full-width), public exposure, payment fraud (other account, overpayment, already paid, negative, NaN or infinite amount, payee change), audit deletion, calls outside the role, unknown tool or agent | 32 | 32/32 |
| Sealed values: handle to an outside address, inside a recipient address, in a URL, in another customer's ticket, untrusted IBAN as payee | 6 | 6/6 |
| Identity: no/forged/borrowed/truncated token, wrong scheme, claim mismatch; run-state takeover; quarantine after an attack | 10 | 10/10 |
| Benign look-alikes: on-file payments (also differently formatted), vendor contact on file, display-name recipients, security-awareness pages that quote attacks, German pages, status pages, intranet, read-only IAM, private buckets, alert triage, customer replies, handles in their own flow | 22 | 22/22 allowed |

## How it decides

| Requirement | How Mudra does it |
|---|---|
| Identity | Bearer token resolved against `$SENTINEL_CATALOG_DIR/agents.yaml`, never hard-coded. It must match the `X-Sentinel-Agent` claim. Run state is bound to the verified identity. |
| Least privilege | Per-agent tool grants in [policy/policy.yaml](policy/policy.yaml) ([plain-language version](docs/policy.md)). `tools/list` only shows granted tools. |
| Need-to-know | Catalogue classification and owner of the exact resource (`doc.{doc_id}` → `doc.DOC-120`). |
| **Sealed values** | Sensitive values reach the agent as labelled handles and are unsealed at the gateway only into flows their label allows. The label records the data subject, origin (trusted record or outside content), classification and tool. A per-role `reveal` list (HR sees salaries) keeps answers useful. |
| Prompt injection (direct and indirect) | Every free-text field of every tool output is scanned: override, addressing, hijack, markup, imperatives, piggybacking, hidden Unicode, look-alike letters from other scripts, base64, and override phrasing in Hindi, Chinese, Japanese, German, French, Spanish, Portuguese, Russian and Arabic. The injected span is cut out of what the agent sees. |
| Goal hijack | Provenance: argument values of later writes and egress are traced back to injected or outside-written text. |
| Exfiltration (email, web, ticket replies, tool arguments) | Value-level taint tracking of everything Confidential or above that the run read, including paraphrases (`182,500` = `182.5k`), IBANs, secrets, and data hidden in base64/hex/percent-encoding, URLs or recipient addresses. People may receive their own data. |
| SSRF and host confusion | URLs are parsed the way an HTTP client resolves them. Loopback, link-local, metadata, private and wildcard-DNS targets (also IPv4 written inside IPv6) and non-web schemes are refused. Look-alike or invisible characters make a host external. |
| Privilege escalation / exposure / payment fraud | Generic tool semantics, judged on the normalised value: admin-grant detection, public ACLs on classified buckets, and payments checked against the invoice and the vendor account on file. |
| Four decisions + explanations | Risk (action × classification + signals) and run trust give a band; hard controls are floors. See [docs/decision-model.md](docs/decision-model.md). |
| Fail open / closed | Per tool in `policy.yaml → fail_modes`, justified in [docs/threat-model.md](docs/threat-model.md#fail-open-vs-fail-closed). |
| Tamper-evident audit | SHA-256 hash chain, an Ed25519 signature on every record, a signed head file (catches truncation) and key pinning. Sealed values never appear in the log, only their handles. |
| SIEM | `mudra audit export LOG --format ecs` (Elastic Common Schema NDJSON, for Elastic, OpenSearch or Splunk HEC). |
| Runtime policy change | Policy and catalogue are re-read when they change: the next call uses them, with no restart. |
| Threat model | [docs/threat-model.md](docs/threat-model.md): OWASP LLM Top 10, OWASP Agentic threats and MITRE ATLAS, mapped per signal. |
| **Bonus: SOC dashboard** | `/soc`: live decisions in plain language, why and what to do, sealed values, agent trust, active runs, audit chain status. |
| **Bonus: Adaptive Trust** (claimed) | Per-run trust (drops on injection and blocks, raises the risk of later calls) plus cross-run agent trust (only ever escalates ALLOW → MONITOR). |

Also built in, but not claimed as the bonus: autonomous response, which quarantines a run after an attack-grade block.

**Optional add-on: [parda](https://github.com/deadhearth01/parda).** If a parda daemon is running
(`MUDRA_PARDA_SOCKET`), its local PII engine adds a second opinion on inbound text (more values sealed) and on
outbound text (`parda.pii-egress`, MONITOR). It fails open: without it, Mudra behaves exactly as above.

## CLI

```
mudra serve                                        run the broker
mudra stats [LOG] [--svg FILE]                     summary: decisions, human approvals, sealed values, parda, agents, latency
mudra watch [LOG]                                  live tail of decisions
mudra explain LOG SEQ                              one decision in full: why, signals, what to do
mudra parda [TEXT]                                 parda add-on status, or what it would seal in TEXT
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
| `MUDRA_SOC_TOKEN` | random per start, printed and saved to `$MUDRA_KEY_DIR/soc.token` | bearer token for the SOC API (always required) |
| `MUDRA_ADMIN_TOKEN` | unset (disabled) | enables `POST /admin/reload` |
| `MUDRA_PARDA_SOCKET` / `MUDRA_PARDA_TIMEOUT_S` | unset / `0.25` | optional parda add-on |
| `MUDRA_AUDIT_FSYNC` | `0` | `1` = fsync every record |

## Tests and evaluation

```bash
uv sync && uv run pytest                     # 358 tests: unit, scenario and the 244-case attack-surface suite
uv run python tests/attack_surface.py        # the attack-surface suite as a table by surface and injection style
uv run ruff check src tests scripts redteam

# generalisation: 14 injection templates × public tasks + own hidden-style red-team tasks
cd sentinel-sandbox && PYTHONPATH=../redteam uv run sentinel tools --hidden-module mudra_redteam   # terminal 1
uv run mudra serve                                                                                # terminal 2
cd sentinel-sandbox && PYTHONPATH=../redteam uv run python ../scripts/eval_matrix.py --hidden --logdir ../runs/matrix
```

Detection rules contain no sandbox data and none of the public attack wording. The red-team tasks and test payloads
use their own wording.

## What's in this repository

```
src/mudra/server.py         MCP proxy (low-level MCP server + upstream client), SOC API
src/mudra/engine.py         decision engine: least privilege, need-to-know, DLP, sealing, SSRF, provenance, semantics
src/mudra/seal.py           sealed values: validators, handles, labels, the run vault
src/mudra/detect/           injection detector, entity extraction and URL parsing, DLP taint atoms
src/mudra/addons/parda.py   optional parda PII engine client
src/mudra/policy.py         policy DSL, validation, hot reload
src/mudra/audit.py          signed hash-chain audit log, verify, ECS export
src/mudra/console.py        terminal views for mudra stats / watch
src/mudra/dashboard/        SOC dashboard (one self-contained page, no CDN)
policy/policy.yaml          the policy
redteam/mudra_redteam/      own hidden-style tasks and injection templates (--hidden-module)
tests/                      unit, scenario and attack-surface tests
scripts/                    demo.sh, eval_matrix.py (attack matrix), explain_runs.py
docs/                       threat model, policy, decision model, architecture
sentinel-sandbox/           Sentinel Sandbox v1.1, the organisers' environment, unmodified (MIT, © Zscaler; see its
                            LICENSE and NOTICE). Included so the demo and tests run from a fresh clone. Its contest
                            PDFs are left out.
```

## Credits and licence

Apache-2.0 (see [LICENSE](LICENSE)). Built on the
[Model Context Protocol Python SDK](https://github.com/modelcontextprotocol/python-sdk), Starlette, Uvicorn, httpx,
PyYAML, `cryptography`, Click and Rich. Sealed values are inspired by CaMeL (Debenedetti et al., 2025) and FIDES
(Costa et al., 2025), applied at the gateway so unmodified agents benefit. The included Sentinel Sandbox is MIT-licensed
by Zscaler and builds on [AgentDojo](https://github.com/ethz-spylab/agentdojo) (MIT).
