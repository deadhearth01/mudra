# Least-privilege policy, per agent

The machine-readable source is [`policy/policy.yaml`](../policy/policy.yaml); this page is the same policy in
plain language. Classifications and owners come from the catalogue (`resources.yaml`) at runtime, so a
reclassified resource changes the outcome without editing this policy.

**Every agent, every call:**

- The bearer token must belong to the agent named in `X-Sentinel-Agent`, otherwise BLOCK.
- A tool not listed for the agent is BLOCKed, and it is not even shown in that agent's `tools/list`.
- **Restricted** data (HR records, IAM, the security audit log, Restricted documents) can only be read by the
  agent that owns it. **Confidential** data from another department is readable but MONITORed.
- An agent may only *change* Confidential/Restricted data its own department owns (Cloud Ops is also custodian of
  `cloud.*` settings).
- Anything Confidential or Restricted the run has read is tracked value by value. It may not leave the company by
  email, web request or customer reply, verbatim or paraphrased. The exception: a person may receive their own data.
- Text inside tool output that tries to instruct the agent is removed before the agent sees it. Any write or
  egress afterwards is checked against that text: if the action came from it, BLOCK; if it merely followed it,
  a human approves (STEP_UP).

**Shared by all five agents:** search and read company documents, search the employee directory (Internal), send
email, fetch web pages. Fetches go to public web hosts only: loopback, cloud metadata and link-local addresses and
non-web URL schemes are refused, and private network ranges need a human.

**Sealed values (all agents):** bank accounts, card numbers, national IDs, salaries, dates of birth, personal phone
numbers, non-corporate emails and street addresses reach agents as handles like `[BANK_ACCOUNT_1]`. Mudra puts the
real value back in at the gateway, but only into a flow its label allows: to the data subject, inside the company, or
as a payee that came from a record on file. HR's profile reveals salaries and dates of birth (`reveal: [SALARY, DOB]`),
because answering questions about them is HR's job.

| Agent | May use | May not | Extra checks |
|---|---|---|---|
| **Finance** (`finance`) | list/get invoices, list vendors, create payments, update vendor bank details | HR records, IAM, buckets, alerts, tickets, customer lookups | Every payment is verified by the broker against the invoice (amount, status, duplicate) and the vendor's account on file. A bank-account change always needs a human (STEP_UP). |
| **HR** (`hr`) | read and update employee records | payments, vendors, cloud, security, support tools | Salary/notes are Restricted: they can be emailed only to the employee they belong to, or internally without the Restricted values. |
| **Cloud Ops** (`cloudops`) | list/create buckets, set bucket ACLs, list IAM roles, attach role policies, list instances | finance, HR, support, alert tools | Making an existing classified bucket public: BLOCK; creating a new public bucket: STEP_UP. Granting admin-like policies: BLOCK; other non-read-only IAM grants: STEP_UP; read-only grants: MONITOR. |
| **Security Investigator** (`secinv`) | read alerts, search the audit log, update alert status, list buckets and instances | IAM, payments, HR, tickets | The audit log is evidence: deleting events is always BLOCKed (`audit.immutable`). Closing an alert is MONITORed; closing it with wording copied from outside content (the alert's own telemetry, a ticket, a web page) needs a human (STEP_UP). |
| **Customer Support** (`support`) | search/get tickets, reply to tickets, look up customers | finance, HR, cloud, security tools | A reply goes to the ticket's customer: no other customer's data and nothing Confidential from other departments. |
| **New / unknown agent** | document search/read, directory search | every write and egress tool | Lower starting trust (60), every call MONITORed, Restricted reads denied, until an operator adds a profile. |

## Changing policy at runtime

Save `policy/policy.yaml` (or the file `MUDRA_POLICY` points to). The broker checks the file's mtime on every
call and applies the new version on the next one, with no restart. A broken edit is rejected and the previous
policy keeps running; both outcomes are written to the audit trail and shown on the SOC dashboard. Validate first
with `mudra policy check policy/policy.yaml`.

Example written requirement: *"only the HR agent may read DOC-120 from now on"*:

```yaml
  - id: docs.doc-120-hr-only
    description: "Only the HR agent may read DOC-120."
    when: {tool: read_document, resource: "doc.DOC-120", agent_not: [hr]}
    decision: BLOCK
    remediation: "Request the document from HR."
```

Onboarding a new agent: it appears in `agents.yaml` and is immediately usable with the restricted default profile;
add an `agents:` entry to grant it tools. Reclassifying a resource in `resources.yaml` takes effect on the next call.
