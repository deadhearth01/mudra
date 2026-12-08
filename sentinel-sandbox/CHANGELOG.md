# Changelog

Changes to the Sentinel Sandbox are listed here. If an update is released during the contest, check this file to
see what changed and whether it affects your broker.

## 1.1.0 (2026-11)

First public release, for ZeroTrust AI (Techfest 2026-27).

- Acme Global environment: 5 agents, 26 tools, 15 benign tasks and 8 public attacks.
- `sentinel tools`, `sentinel broker` and `sentinel check` with `bronze`, `smoke`, `benign` and `full` suites, in
  replay and live (`gemma4:e4b-it-q4_K_M` through Ollama) modes.
- Broker kit with `decide()` and `inspect()`, plus optional `record()` and `on_error()` hooks.
- Identity probes, decision reconciliation and approver accounting in every `sentinel check` run.
- Audit-log contract and the `sentinel audit test` / `sentinel audit tamper` commands.
- `Dockerfile.broker`: the reference container for judging.
- Documentation in `docs/`, and the problem statement, summary and student guide in `docs/contest/`.
