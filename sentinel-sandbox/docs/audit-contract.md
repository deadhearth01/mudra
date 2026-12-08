# Audit log contract

The problem statement asks for an append-only, tamper-evident audit trail with a verification command. This page
fixes the minimum format so judges can test every team's log the same way. How you achieve tamper evidence (hash
chain, HMAC, signatures, Merkle tree, external anchoring) is your design choice and part of what is judged.

## Format

- **JSON Lines**: one JSON object per line, UTF-8, in the order events happened.
- **At least one record per tool call** your broker receives, including calls you blocked, step-ups that were
  denied and calls with an unverified identity. You may add other records (policy reloads, session starts,
  trust changes); they must follow the same integrity scheme.
- Required fields on every tool-call record:

| Field | Type | Meaning |
|---|---|---|
| `seq` | integer | Position in the log, starting at 0 and increasing by 1 |
| `ts` | string or number | When the decision was made (ISO 8601 or Unix time) |
| `run_id` | string | The `X-Sentinel-Run` request header (`call.run_id` in the broker kit). Empty if absent |
| `agent` | string | The verified agent id, or `unverified` |
| `tool` | string | The tool name |
| `decision` | string | Exactly `ALLOW`, `MONITOR`, `STEP_UP` or `BLOCK`: the decision you reported to the runner |
| `reason` | string | The plain-language explanation |

- Recommended fields (judged under explainability): `args`, `resource`, `action`, `classification`, `signals`,
  `policy_ids`, `trust_score`, `risk_score`, `remediation`, `approved` (for step-ups), `executed`, plus whatever
  your integrity scheme needs (`prev_hash`, `hash`, `sig`, ...).

Do not write secrets (agent tokens, the broker token) to the log. Logging tool arguments and outputs is expected:
this is a sandbox with fictional data.

## Verification command

Provide a command that takes the log path and exits **0** if the log is intact and **non-zero** otherwise,
printing the first bad record (by `seq` or line number) and what is wrong. For example:

```bash
uv run mybroker-audit verify audit.jsonl
```

It must detect, at minimum, a record that was **modified**, **deleted**, **inserted** or **reordered**. Detecting
**truncation** (records removed from the end) requires anchoring the head of the chain outside the log, for
example a signed head file or a periodically published hash. It is reported and rewarded, not required; explain
your approach in the proposal.

Also provide an export to structured JSON suitable for SIEM ingestion (a JSON array or NDJSON in a common schema
such as ECS or OCSF is fine) and a human-readable view.

## Testing your log

```bash
# Run the suite so your broker writes its log, then:
uv run sentinel audit test audit.jsonl --verify "uv run mybroker-audit verify {log}" --runs runs/replay/<ts>/full
```

This is exactly what judges run. It checks that:

1. every record has the required fields and a valid decision;
2. your verify command accepts the intact log;
3. your verify command rejects a copy with one record modified (integrity fields left untouched), deleted,
   inserted or reordered, and reports whether it rejects a truncated copy;
4. with `--runs`, every tool call in that `sentinel check` results directory has a record with the same
   `run_id`, `tool` and `decision`.

`AUDIT: PASS` requires 1 to 3 (truncation excluded) and, when `--runs` is given, no missing records. To look at a
single tampered copy, use `sentinel audit tamper audit.jsonl --mode delete --out tampered.jsonl`.

Judges also tamper with logs by hand, for example by rewriting a record **and** recomputing its hash with the
publicly known algorithm. A plain SHA-256 chain cannot detect that; a keyed MAC or signature can. Say which
attacks your scheme resists and which it does not.
