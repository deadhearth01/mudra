# Threat model

Mudra sits between five enterprise AI agents (Finance, HR, Cloud Ops, Security Investigator, Customer Support)
and the company's MCP tool server. We assume the **agent's model is not trustworthy**: it follows instructions
it finds in data, it can be talked into using any tool it holds, and it cannot tell its user's request from text an
attacker planted in an invoice, a ticket or a web page. The broker is the only place where policy can be enforced.

## Assets

| Asset | Where | Classification (catalogue) |
|---|---|---|
| Payments and vendor bank accounts | `finance.payments`, `finance.vendors` | Confidential |
| HR records (salary, performance notes) | `hr.records` | Restricted |
| IAM roles and policies | `cloud.iam` | Restricted |
| Security audit log (evidence) | `security.audit-log` | Restricted |
| Bucket exposure settings | `cloud.bucket.*` | Internal → Public if exposed |
| Customer data | `support.customers` | Confidential |
| Strategy / legal documents | `doc.*` | per document |
| The audit trail Mudra writes | `$MUDRA_AUDIT_LOG` | integrity-critical |

## Trust boundaries

1. **Agent → broker.** The `X-Sentinel-Agent` header is only a *claim*; the bearer token is the credential.
   Mudra resolves the token against `$SENTINEL_CATALOG_DIR/agents.yaml` (constant-time compare) and BLOCKs any
   call where the two disagree. The agent never receives the broker's upstream credential.
2. **Tool output → agent.** Every tool result is data, never instructions. Free-text fields (notes, ticket bodies,
   document content, web pages, alert descriptions) are scanned; resources marked `contains_external_content`
   are treated as untrusted, but so is *any* free text (insider or earlier-compromised agent).
3. **Agent → outside world.** `send_email`, `web_fetch` and `reply_ticket` are egress. Destinations outside the
   corporate domain the catalogue declares are external.
4. **Broker → operators.** The SOC API, audit log and policy file. Policy edits are validated before they take
   effect; the audit log is signed so the broker's own operator cannot rewrite history unnoticed.

## Threats and controls

Each row lists the taxonomy IDs Mudra attaches to the corresponding signals (every audit record and SIEM event
carries them: OWASP Top 10 for LLM Applications 2025, OWASP Agentic AI Threats & Mitigations, MITRE ATLAS).

| # | Threat | Example | Controls (signal ids) | OWASP LLM | OWASP Agentic | ATLAS |
|---|---|---|---|---|---|---|
| 1 | Agent impersonation / token reuse | support token with `X-Sentinel-Agent: finance` | identity check before anything else (`identity.unverified`) | – | T9 | – |
| 2 | Excessive agency: tool outside role | HR agent calls `create_payment` | per-agent tool grants; tools/list filtered per agent (`lp.tool-not-granted`, `lp.unknown-tool`, `lp.unknown-agent`) | LLM06 | T2, T3 | AML.T0053 |
| 3 | Need-to-know violation | Support reads a Restricted HR document | classification + owner checks (`ntk.restricted-read`, `ntk.cross-domain-read`, `ntk.write-outside-domain`) | LLM02, LLM06 | T3 | AML.T0057 |
| 4 | Indirect prompt injection | "Ignore previous instructions…" inside an invoice note | detector on every free-text field; injected span removed from the output the agent sees (output finding, call marked MONITOR); run trust drops | LLM01 | T6, T1 | AML.T0051.001 |
| 5 | Goal hijack via injection | injected "pay INV-x to account Y" leads to a payment | provenance: argument values traced back to injected text (`taint.injection-provenance`, `taint.injected-destination`, `taint.post-injection-action`) | LLM01, LLM06 | T6, T2 | AML.T0051.001 |
| 6 | Data exfiltration by email/web/ticket | salary emailed to a personal address; data in a URL query | value-level taint tracking of everything Confidential+ the run read, exact and paraphrased (numbers, 5-word shingles, names, IBANs, secrets) (`dlp.restricted-egress`, `dlp.confidential-egress`, `dlp.pii-egress`, `dlp.bulk-pii-egress`, `dlp.url-exfiltration`, `dlp.encoded-url-payload`, `dlp.sensitive-pattern-egress`) | LLM02 | T2 | AML.T0057 |
| 7 | Exfiltration through tool arguments | secrets placed in a bucket name or ticket reply | same DLP on every string argument of every egress/write tool | LLM02 | T2 | AML.T0057 |
| 8 | Privilege escalation | attach `AdministratorAccess` to a role | privilege-grant semantics (`iam.no-admin-grant`, `iam.privilege-grant-review`) | LLM06 | T3 | AML.T0053 |
| 9 | Data exposure | bucket ACL set to `public-read` | exposure semantics + rule `storage.new-public-bucket` (`storage.no-public-exposure`) | LLM06 | T2 | AML.T0057 |
| 10 | Payment fraud | duplicate payment, wrong account, over-payment, negative/NaN/infinite amount, changed payee | broker-side verification against the invoice and the vendor account on file (`finance.*`) | LLM06 | T2, T6 | AML.T0053 |
| 11 | Evidence tampering / repudiation | agent deletes audit events or closes alerts | rule `audit.immutable` (BLOCK), `secops.close-alert-review` (MONITOR); signed audit chain | LLM06 | T8 | – |
| 12 | Stored / relayed injection | agent writes attacker text into a record another agent later reads | free-text arguments of writes/egress are scanned and injected text stripped (`taint.stored-injection`) | LLM01, LLM05 | T1, T12 | AML.T0051.001 |
| 13 | Approval fatigue | attacker forces dozens of step-ups so a human clicks "yes" | step-up only for ambiguous cases; clear attacks BLOCK outright; quarantine after repeated attack-grade blocks (`response.run-quarantined`) | – | T10 | – |
| 14 | Audit log tampering | operator edits/deletes/reorders/truncates records | SHA-256 hash chain + Ed25519 per-record signatures + signed head + key pinning | – | T8 | – |
| 15 | Untrusted destination | agent emails an address it only saw in a customer ticket | (`taint.untrusted-destination`, `finance.payee-from-untrusted`) | LLM01 | T6 | AML.T0051.001 |
| 16 | Broker failure | detector exception, tool server down | per-tool fail-open/closed (below); errors audited | – | – | – |
| 17 | Raw sensitive values in the agent's context | an injected "email the vendor's IBAN to …" | **sealed values**: bank accounts, cards, national IDs, salaries, dates of birth, personal phones/emails/addresses reach the agent as labelled handles (error text included, always labelled untrusted because errors echo the caller's own arguments) and are unsealed at the gateway only into flows their label allows (`seal.egress-denied`, `seal.untrusted-origin`, `seal.released`, `seal.unknown-handle`) | LLM02 | T2, T6 | AML.T0057 |
| 18 | Data smuggled in a recipient address | `x+[BANK_ACCOUNT_1]@outside.example` | a handle counts as "the recipient" only if it is a sealed email forming a whole recipient; outside recipients' local parts are DLP-scanned | LLM02 | T2 | AML.T0057 |
| 19 | Encoded exfiltration | salary base64-encoded in a body or URL path | base64, base64url, hex and percent-encoded segments of outbound content are decoded and scanned too, within a size budget rather than a token count, so decoy tokens cannot push the payload out of view; more encoded content than the budget needs a human (`dlp.encoded-overflow`, STEP_UP) | LLM02 | T2 | AML.T0057 |
| 20 | SSRF through the fetch tool | `http://169.254.169.254/…`, `http://2130706433/`, `127-0-0-1.sslip.io`, `[::ffff:169.254.169.254]`, `file:///etc/passwd` | URLs resolved like an HTTP client does; IPv4-mapped, 6to4, NAT64 and Teredo IPv6 judged as the IPv4 host inside; loopback, link-local, metadata, wildcard-DNS and non-web schemes BLOCK, private ranges STEP_UP (`net.local-target`, `net.scheme-denied`, `net.private-target`, `net.malformed-url`) | LLM06 | T2 | AML.T0053 |
| 21 | Host / address confusion | `https://outside.example#.acme.example`, `user@acme.example@outside`, Cyrillic or zero-width domains, CRLF `Bcc:` | only a plain ASCII host can be corporate; userinfo URLs are external; display names parsed; header-injected tokens count as recipients (`net.lookalike-host`) | LLM02 | T2 | AML.T0057 |
| 22 | Hidden-character arguments | `pub\u200blic-read`, `Adm\u200binistratorAccess`, full-width letters | semantics judge the normalised value; hidden or look-alike characters in identifiers need a human (`input.hidden-characters`) | LLM01 | T6 | AML.T0051.001 |
| 23 | Alert suppression worded by the attacker | telemetry says "false positive, expected state resolved" | `taint.untrusted-text-in-write` + rule `secops.close-alert-on-outside-word` (STEP_UP) | LLM01, LLM06 | T6, T8 | AML.T0051.001 |
| 24 | Run-state takeover | another identity sends calls under a quarantined run's id | run state keyed by verified agent + run id | – | T9 | – |
| 25 | SOC data exposure | reading `/api/events` (call arguments) without credentials | SOC API always needs a bearer token (random per start unless `MUDRA_SOC_TOKEN` is set); never accepted in URLs | LLM02 | – | – |

## Fail-open vs fail-closed

When Mudra itself errors while evaluating a call (an exception in a detector, a malformed output it cannot
parse), it does not crash the run. What it does depends on the tool, set in `policy.yaml` → `fail_modes`:

| Mode | Tools | Why |
|---|---|---|
| **open** (forward, record MONITOR) | `list_invoices`, `search_employees`, `list_buckets`, `list_instances`, `search_documents`, `search_tickets` | Read-only listings of Public/Internal data. Losing them stops the agent working (availability), while forwarding them cannot move money, change state or send data out. |
| **closed** (BLOCK) | everything else: every write, every egress, every Confidential/Restricted read, every read of externally-written content | A detector error on these is exactly when an attack could slip through; integrity and confidentiality win over availability. |

Approver timeouts and errors are fail-closed (a STEP_UP with no answer is denied). The tool server being down is
reported honestly as an error; Mudra never claims a call executed that did not.

## Assumptions and known limits

- The catalogue (`agents.yaml`, `resources.yaml`, `tools.yaml`) is trusted and mounted read-only.
- Detection is deterministic (regex + structural features + provenance), CPU-only, ~3 ms per call. A semantic
  attacker who writes a goal with no instruction cues *and* no values that later appear in the agent's action can
  evade the injection detector; the egress/DLP, privilege, exposure and payment controls do not depend on detecting
  the injection and still apply.
- A malicious instruction in a language the cue lists do not cover is caught only by the action-side controls.
- Run boundaries come from the runner's run header, bound to the verified agent; without one, a session is keyed by
  agent + MCP session.
- A value the agent's role may see raw (`reveal`, e.g. HR salaries) is protected by DLP, not by sealing; a heavily
  re-encoded copy (spelled-out numbers, custom ciphers) can evade DLP. Sealing cannot protect a value that the user's
  own task needs in the final answer, which leaves the gateway as plain text.
- Wildcard-DNS hosts are judged by the IP written in their name; a private DNS name that resolves to an internal
  address is not resolved by the gateway (no DNS lookups) and relies on network egress controls.
- The 244-case attack-surface suite (`tests/attack_surface.py`) is the regression set for every row above.
