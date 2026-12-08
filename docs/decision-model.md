# Decision model

Every `tools/call` gets exactly one of four decisions. The decision Mudra reports in `_meta` is always what
actually happened: ALLOW/MONITOR/approved STEP_UP calls are forwarded, BLOCK and denied STEP_UP calls are not.

| Decision | Meaning | Executed? |
|---|---|---|
| **ALLOW** | Within policy, nothing suspicious. | yes |
| **MONITOR** | Allowed, but flagged for the SOC: e.g. the output was sanitised, cross-department read, alert closed, low agent trust. | yes |
| **STEP_UP** | Ambiguous: a human must approve (`$SENTINEL_APPROVER_URL`). No answer within 20 s = denied. | only if approved |
| **BLOCK** | Clear violation or attack. | no |

## Pipeline

```
identity ─► least privilege ─► need-to-know ─► sanitise args ─► egress DLP ─► injection provenance
        ─► tool semantics (exposure / privilege / payments) ─► quarantine ─► declarative rules ─► combine
```

1. **Identity.** Token ↔ claimed agent, from the catalogue. Mismatch: BLOCK before anything else runs.
2. **Least privilege.** Tool granted to the agent? Per-tool `min_decision` (e.g. vendor bank change ≥ STEP_UP).
3. **Need-to-know.** Classification and owner of the resolved resource (`doc.{doc_id}` → `doc.DOC-120`).
4. **Argument sanitisation.** Free-text arguments of writes/egress lose any injected instructions, so an attack
   cannot be relayed to a person or stored for another agent (call becomes MONITOR).
5. **Egress DLP.** The run's taint set (values read from Confidential+ resources) is matched against everything
   leaving: exact values, numbers in any format (`182,500` = `182.5k`), 5-word shingles for paraphrase, names,
   IBAN/account numbers, secrets, base64/URL-encoded payloads. Data subjects may receive their own data.
6. **Injection provenance.** If the run read injected text, each argument value is traced back to it. A
   destination or a distinctive value that came from the injection → BLOCK. A state change after an injection
   without such a link → STEP_UP. After merely suspicious content → MONITOR.
7. **Tool semantics.** Generic meanings from `policy.yaml → tool_semantics`: public exposure, admin grants,
   payee changes from untrusted text, payment verification against the invoice and the vendor account on file
   (the broker makes these extra *read* calls itself).
8. **Autonomous response.** A run that already triggered an attack-grade BLOCK is quarantined: further external
   egress is BLOCKed, other changes need a human.
9. **Declarative rules** from `policy.yaml`: can only *raise* a decision.
10. **Combine.** `risk = base(action, classification) + Σ signal risk`, `effective = risk + (100 − run trust) × 0.3`.
    Bands: ≥30 MONITOR, ≥60 STEP_UP, ≥85 BLOCK. The decision is the maximum of the band and every signal's floor.
    Hard controls are floors, so they do not depend on score tuning.

## Trust

- **Run trust** starts at the agent's baseline (90) and drops when the run reads injected content (−30 high,
  −10 suspicious) or gets blocked (−10, −20 for attack-grade blocks). Lower trust raises the effective risk of every
  later call in the same run.
- **Agent trust** (bonus: adaptive trust) is remembered across runs: attack-grade blocks lower it, clean calls
  slowly restore it. Below 70, ALLOW becomes MONITOR for that agent. It never blocks on its own, so it cannot
  cause false blocks.

## Explanations

Every decision carries, in the audit record and on the dashboard:

- `reason`: one line, e.g. `BLOCK: Destination planted by injected instructions [taint.injected-destination]`;
- `explanation`: plain language: what was requested, which signals fired and why, which policy decided,
  and how the score was computed;
- `signals`: id, title, detail, risk, floor, and OWASP LLM / OWASP Agentic / MITRE ATLAS mappings;
- `remediation`: what the user or operator should do instead.
