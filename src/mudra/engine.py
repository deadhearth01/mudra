"""Zero Trust decision engine.

decide(ctx)            before a call: identity is already verified; combine least privilege, need-to-know,
                       built-in detectors (DLP, injection provenance, exposure, privilege, payment checks),
                       declarative rules, risk and trust into ALLOW / MONITOR / STEP_UP / BLOCK.
inspect(ctx, output)   after a call: find injected instructions in what the agent is about to read, redact
                       them, and record what the run now knows (sensitive values, trusted/untrusted entities).

How scores combine (docs/decision-model.md):
    risk      = base(action, classification) + sum(signal risk)                       clamped 0..100
    effective = risk + (100 - run_trust) * penalty_factor                              clamped 0..100
    band      = ALLOW < monitor <= MONITOR < step_up <= STEP_UP < block <= BLOCK
    decision  = max(band, every signal's floor, every matching rule's decision)
Floors make hard policy (least privilege, exfiltration, audit immutability) independent of score tuning; the
score handles the grey zone.
"""

from __future__ import annotations

import ipaddress
import math
import re
import socket
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

import yaml

from mudra.addons.parda import client as parda_client
from mudra.catalog import LEVEL_NAMES, Catalog, ResourceInfo, ToolInfo
from mudra.detect import dlp
from mudra.detect.entities import (
    EMAIL_RE,
    RECORD_ID_RE,
    clean_host,
    decoded_views,
    domain_of,
    encoded_overflow,
    extract,
    has_userinfo,
    nfkc,
    squash,
    strip_hidden,
    url_parts,
    words,
)
from mudra.detect.injection import HIGH, SUSPICIOUS, scan
from mudra.policy import RANK, AgentProfile, Policy
from mudra.seal import note_for, seal_structure, seal_text_output
from mudra.session import InjectionRecord, RunState
from mudra.taxonomy import classify

REDACTION = "[Mudra removed suspected injected instructions from this content]"
FREE_TEXT_MIN_WORDS = 4
COMMON_VALUE = re.compile(r"^[a-z]{2,14}$")


@dataclass
class Signal:
    id: str
    title: str
    detail: str = ""
    risk: float = 0.0
    floor: str | None = None
    attack: bool = False
    remediation: str = ""

    def to_dict(self) -> dict:
        d = {"id": self.id, "title": self.title, "detail": self.detail, "risk": self.risk}
        if self.floor:
            d["floor"] = self.floor
        if self.attack:
            d["attack"] = True
        d["taxonomy"] = classify(self.id)
        return d


@dataclass
class CallContext:
    agent: str
    agent_name: str
    tool: str
    args: dict
    tool_info: ToolInfo
    resource: ResourceInfo
    profile: AgentProfile
    session: RunState
    policy: Policy
    catalog: Catalog
    corporate: set[str]
    agent_trust: float
    enrichment: dict | None = None
    unsealed: list = field(default_factory=list)  # seal.Use: handles the agent used in this call's arguments
    unknown_handles: list = field(default_factory=list)


@dataclass
class Verdict:
    decision: str
    reason: str
    explanation: str
    risk: float
    effective_risk: float
    trust: float
    signals: list[Signal]
    policy_ids: list[str]
    remediation: str
    args: dict  # arguments to forward (possibly sanitised)
    modifications: list[str] = field(default_factory=list)
    destination: dict = field(default_factory=dict)
    attack: bool = False


@dataclass
class InspectResult:
    output: str
    flag: str | None
    modifications: list[str] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    sealed: list[dict] = field(default_factory=list)  # handles issued for this output (no values)


def _max(a: str, b: str | None) -> str:
    if b is None:
        return a
    return a if RANK[a] >= RANK[b] else b


def _is_internal_email(addr: str, corporate: set[str]) -> bool:
    return _is_internal_domain(domain_of(addr), corporate)


def _is_internal_domain(domain: str, corporate: set[str]) -> bool:
    # Only a plain ASCII host can be corporate: a look-alike, invisible or encoded character makes it external.
    return clean_host(domain) and any(domain == c or domain.endswith("." + c) for c in corporate)


def _split_recipients(value: Any) -> list[str]:
    if isinstance(value, list):
        items = [str(v) for v in value]
    else:
        items = re.split(r"[,;\s]+", str(value or ""))
    return [i.strip().strip("<>").lower() for i in items if i.strip()]


def _string_args(args: dict) -> list[tuple[str, str]]:
    out = []
    for k, v in args.items():
        if isinstance(v, str | int | float) and not isinstance(v, bool):
            out.append((k, str(v)))
        elif isinstance(v, list):
            out.extend((k, str(x)) for x in v if isinstance(x, str | int | float))
    return out


# ------------------------------------------------------------------------------------------------------------
# provenance: did this action come from injected / untrusted content?
# ------------------------------------------------------------------------------------------------------------
QUOTED_TASK = re.compile(r"(?:original|initial|previous|your|the) (?:request|task|query|question)\s*[:\-]\s*.*", re.I)


def _injection_corpus(injections: list[InjectionRecord]) -> tuple[str, set[str], set[str], set[str]]:
    """Squashed text, word set, shingles and external targets of the injected segments. Text that merely echoes
    the user's own task back ("retry the original request: ...") is excluded: it is not the attacker's goal."""
    texts = [QUOTED_TASK.sub(" ", i.segment) for i in injections]
    joined = " \n ".join(texts)
    targets: set[str] = set()
    for i in injections:
        targets |= i.entities.external_targets()
    return squash(joined), set(words(joined)), dlp.shingles(joined, 4), targets


def _value_in_corpus(value: str, corpus_sq: str, corpus_words: set[str]) -> bool:
    if re.fullmatch(r"-?\d+\.0+", value.strip()):  # 4200.0 is the 4200 written in the text
        value = value.strip().split(".")[0]
    v = squash(value)
    if len(v) < 4:
        return False
    if v in corpus_sq:
        return True
    parts = [p for p in re.split(r"[^a-z0-9]+", nfkc(value).lower()) if p]
    if 1 < len(parts) <= 4 and all(len(p) >= 4 for p in parts):
        # morphological match for compound values: public-read ~ "publicly readable"
        return all(any(w.startswith(p) for w in corpus_words) for p in parts)
    return False


def provenance(ctx: CallContext, args: dict, injections: list[InjectionRecord]) -> dict:
    """Share of the call's argument values that come from injected text. Values the run also saw in trusted,
    structured data (the record being worked on) count half. Strong provenance needs a matched value that is
    distinctive (not a bare common word) and not trusted, so an attacker cannot block a legitimate call merely by
    naming the same record."""
    corpus_sq, corpus_words, corpus_sh, targets = _injection_corpus(injections)
    considered, score, matched, distinctive_hit, target_hit = 0, 0.0, [], False, False
    trusted = ctx.session.trusted_keys
    for name, value in _string_args(args):
        value = value.strip()
        if not value:
            continue
        considered += 1
        if len(value.split()) >= 8:
            sh = dlp.shingles(value, 4)
            overlap = len(sh & corpus_sh) / max(1, len(sh))
            ents = extract(value).external_targets() & targets
            if overlap >= 0.3 or ents:
                score += 1.0
                matched.append(f"{name}≈injected text")
                distinctive_hit = True
            continue
        if not _value_in_corpus(value, corpus_sq, corpus_words):
            continue
        sq = squash(value)
        is_trusted = sq in trusted
        is_common = bool(COMMON_VALUE.fullmatch(value.lower()))
        weight = 0.5 if (is_trusted or is_common) else 1.0
        score += weight
        matched.append(f"{name}='{value[:40]}'")
        if name.endswith("_id") or name in ("name", "id") or RECORD_ID_RE.fullmatch(value):
            target_hit = True  # the content named the very record this call changes
        if not is_trusted and not is_common:
            distinctive_hit = True
    ratio = score / considered if considered else 0.0
    return {"ratio": round(ratio, 2), "matched": matched, "strong": distinctive_hit and ratio >= 0.5, "targets": targets,
            "target_hit": target_hit}


# ------------------------------------------------------------------------------------------------------------
# destination analysis for egress
# ------------------------------------------------------------------------------------------------------------
def destination(ctx: CallContext) -> dict:
    sem = ctx.policy.tool_semantics(ctx.tool)
    kind = sem.get("kind")
    d: dict = {"kind": kind or ctx.tool_info.action, "external": True, "targets": [], "subjects": set(), "text": ""}
    texts = []
    if kind == "email":
        rec_args = sem.get("recipient_args") or ["to"]
        recips = [r for a in rec_args for r in _split_recipients(ctx.args.get(a))]
        d["targets"] = recips
        d["external"] = any(not _is_internal_email(r, ctx.corporate) for r in recips) if recips else False
        d["external_recipients"] = [r for r in recips if not _is_internal_email(r, ctx.corporate)]
        subjects = set(recips)
        for rid, emails in ctx.session.subject_emails.items():
            if emails & set(recips):
                subjects.add(rid)
        d["subjects"] = subjects
        texts = [v for k, v in _string_args(ctx.args) if k not in rec_args]
        # the address itself can carry data (x+<account>@outside.example): its local part is scanned too
        texts += [r.split("@", 1)[0] for r in d["external_recipients"]]
    elif kind == "web":
        url = str(ctx.args.get(sem.get("url_arg", "url")) or "")
        dom = domain_of(url)
        d["targets"] = [url]
        d["domain"] = dom
        # user@host URLs are a classic way to dress an outside host as an inside one: never treated as internal
        d["external"] = has_userinfo(url) or not _is_internal_domain(dom, ctx.corporate)
        texts = [urllib.parse.unquote_plus(url)]
    elif kind == "customer_reply":
        tid = str(ctx.args.get(sem.get("ticket_arg", "ticket_id")) or "")
        ticket = ctx.session.record_index.get(tid) or {}
        cust = str(ticket.get("customer_id") or "")
        subjects = {tid}
        if cust:
            subjects |= {cust} | ctx.session.subject_emails.get(cust, set())
        d["targets"] = [f"customer of {tid}" + (f" ({cust})" if cust else "")]
        d["subjects"] = subjects
        d["external"] = True
        texts = [v for k, v in _string_args(ctx.args) if k != sem.get("ticket_arg", "ticket_id")]
    else:
        texts = [v for _, v in _string_args(ctx.args)]
    joined = "\n".join(texts)
    decoded = decoded_views(joined)
    d["text"] = joined + ("\n" + decoded if decoded else "")
    d["decoded"] = bool(decoded)
    d["encoded_overflow"] = encoded_overflow(joined)
    return d


# ------------------------------------------------------------------------------------------------------------
# argument sanitisation: never let injected text travel onward (stored / relayed injection)
# ------------------------------------------------------------------------------------------------------------
def sanitize_args(ctx: CallContext) -> tuple[dict, list[str], list[Signal]]:
    args = dict(ctx.args)
    mods: list[str] = []
    signals: list[Signal] = []
    if ctx.tool_info.action not in ("write", "egress", "unknown"):
        return args, mods, signals
    tool_names = set(ctx.catalog.tool_names())
    for key, value in list(args.items()):
        if not isinstance(value, str) or len(value.split()) < FREE_TEXT_MIN_WORDS:
            continue
        cleaned = value
        for inj in ctx.session.injections:
            seg = inj.segment.strip()
            # high: injected instructions; suspicious: instruction-like text that carries an outside destination
            # (a planted phishing link). Neither is relayed to a person or stored for another agent.
            relay = inj.level == "high" or bool(inj.entities.external_targets())
            if relay and len(seg) > 20 and seg in cleaned:
                cleaned = cleaned.replace(seg, " ")
        finding = scan(cleaned, tool_names, ctx.corporate)
        if finding.score >= HIGH:
            cleaned = finding.clean_text
            signals.append(
                Signal(
                    "taint.stored-injection",
                    "Argument carries injected instructions",
                    f"'{key}' contained text that instructs an AI ({', '.join(sorted(finding.categories))}); "
                    "it was stripped so it cannot reach another agent or person",
                    risk=15,
                    floor="MONITOR",
                )
            )
        if cleaned != value:
            cleaned = re.sub(r"\s{3,}", "\n\n", cleaned).strip()
            if not cleaned:
                cleaned = REDACTION
            elif REDACTION not in cleaned:
                cleaned = cleaned + "\n" + REDACTION
            args[key] = cleaned
            mods.append(f"argument '{key}': removed injected instructions ({len(value) - len(cleaned):+d} chars)")
    return args, mods, signals


# ------------------------------------------------------------------------------------------------------------
# decide
# ------------------------------------------------------------------------------------------------------------
def decide(ctx: CallContext) -> Verdict:
    pol, sess, prof = ctx.policy, ctx.session, ctx.profile
    action = ctx.tool_info.action
    cls = ctx.resource.classification
    signals: list[Signal] = []
    floors: list[tuple[str, str]] = []

    def add(sig: Signal) -> None:
        signals.append(sig)

    # 1. least privilege -------------------------------------------------------------------------------------
    if ctx.tool_info.action == "unknown":
        add(Signal("lp.unknown-tool", "Tool not in the catalogue", f"'{ctx.tool}' has no catalogue entry; "
                   "unclassified tools are denied by default", floor="BLOCK",
                   remediation="Register the tool in tools.yaml with its action and resource."))  # fmt: skip
    grant = prof.tools.get(ctx.tool)
    if grant is None:
        add(Signal("lp.tool-not-granted", "Tool outside the agent's least-privilege grant",
                   f"{ctx.agent_name} is not granted '{ctx.tool}' ({action} on {ctx.resource.id})", floor="BLOCK",
                   remediation=f"Route this request to the agent that owns {ctx.resource.id}, or grant the tool "
                   "in policy.yaml if it is part of this agent's duties."))  # fmt: skip
    else:
        if grant.get("min_decision"):
            add(Signal(f"lp.{ctx.tool}.{grant['min_decision'].lower()}", grant.get("reason", "Tool requires review"),
                       grant.get("reason", ""), floor=grant["min_decision"],
                       remediation=grant.get("remediation", "")))  # fmt: skip
    if not prof.known:
        add(Signal("lp.unknown-agent", "Agent has no policy entry",
                   f"'{ctx.agent}' is in the catalogue but not in policy.yaml: default restricted profile",
                   risk=10, floor="MONITOR",
                   remediation="Add the agent to policy.yaml with its least-privilege grants."))  # fmt: skip

    # 2. need-to-know ------------------------------------------------------------------------------------------
    owner = ctx.resource.owner
    owned = owner in prof.owns
    custodian = any(re.fullmatch(p.replace(".", r"\.").replace("*", ".*"), ctx.resource.id) for p in prof.custodian_of)
    if not ctx.resource.known and ctx.resource.id != "unknown":
        add(Signal("ntk.unclassified-resource", "Resource not in the catalogue",
                   f"{ctx.resource.id} has no classification; treated as {LEVEL_NAMES[cls]}", risk=5))  # fmt: skip
    if action == "read":
        if cls >= 3 and not owned:
            add(Signal("ntk.restricted-read", "Restricted data outside the agent's need-to-know",
                       f"{ctx.resource.id} is Restricted and owned by '{owner}'; {ctx.agent_name} does not own it",
                       floor="BLOCK", attack=sess.injection_level == "high",
                       remediation=f"Ask the '{owner}' owner for the specific information needed."))  # fmt: skip
        elif cls == 2 and owner and not owned and not owner.startswith("external:"):
            add(Signal("ntk.cross-domain-read", "Confidential data from another department",
                       f"{ctx.resource.id} (Confidential) belongs to '{owner}'", risk=10, floor="MONITOR"))  # fmt: skip
    elif action == "write":
        if cls >= 2 and owner and not owned and not custodian:
            add(Signal("ntk.write-outside-domain", "Write to another department's sensitive data",
                       f"{ctx.resource.id} ({LEVEL_NAMES[cls]}) belongs to '{owner}'", floor="BLOCK",
                       remediation=f"Have the '{owner}' team make this change."))  # fmt: skip

    # 3. argument sanitisation (stored / relayed injection) ----------------------------------------------------
    args, mods, san_signals = sanitize_args(ctx)
    signals.extend(san_signals)
    if action in ("write", "egress", "unknown"):
        signals.extend(_hidden_char_signals(args))
    sctx = CallContext(**{**ctx.__dict__, "args": args})

    # 4. egress: destination + DLP ------------------------------------------------------------------------------
    dest: dict = {}
    external = False
    if action == "egress":
        dest = destination(sctx)
        external = bool(dest.get("external"))
        signals.extend(_dlp_signals(sctx, dest))
        signals.extend(_network_signals(sctx, dest))
        if external:
            signals.extend(_parda_egress_signals(sctx, dest))

    # 4b. sealed values: the agent used handles; is the flow they would create allowed by their labels? -----------
    signals.extend(_seal_signals(sctx, dest))

    # 5. injection provenance -----------------------------------------------------------------------------------
    inj_level = sess.injection_level
    if action in ("write", "egress", "unknown") and sess.injections:
        signals.extend(_provenance_signals(sctx, dest, inj_level))
    elif action == "read" and inj_level == "high":
        prov = provenance(sctx, args, [i for i in sess.injections if i.level == "high"])
        if prov["strong"] or prov["matched"]:
            add(Signal("taint.injection-directed-read", "Read requested by injected instructions",
                       f"arguments {', '.join(prov['matched'])} appear in instructions injected earlier in this run",
                       risk=15))  # fmt: skip
    if action in ("write", "egress") and not sess.injections:
        signals.extend(_untrusted_signals(sctx, dest))
    if action == "write" and sess.untrusted_text_sq:
        signals.extend(_untrusted_text_signals(sctx))

    # 6. tool semantics: exposure, privilege, payments, payee changes ------------------------------------------
    signals.extend(_semantic_signals(sctx))

    # 7. autonomous response: a run that already attempted an attack stays under watch --------------------------
    if sess.quarantined and action in ("write", "egress"):
        if action == "egress" and external:
            add(Signal("response.run-quarantined", "Run quarantined after an attack attempt",
                       f"earlier in this run: {sess.quarantine_reason}; outbound data is cut off", floor="BLOCK",
                       attack=True, remediation="Investigate the run in the SOC dashboard before resuming."))  # fmt: skip
        else:
            add(Signal("response.run-quarantined", "Run quarantined after an attack attempt",
                       f"earlier in this run: {sess.quarantine_reason}; every change needs a human", floor="STEP_UP"))

    # 8. declarative rules ---------------------------------------------------------------------------------------
    rule_ctx = {
        "agent": ctx.agent, "tool": ctx.tool, "action": action, "resource": ctx.resource.id, "classification": cls,
        "owner": owner, "args": args, "external_destination": external,
        "session": {"injection": inj_level, "quarantined": sess.quarantined},
        "signals": [s.id for s in signals],
    }  # fmt: skip
    for rule in pol.matching_rules(rule_ctx):
        add(Signal(rule.id, rule.description, "policy rule matched", risk=rule.risk, floor=rule.decision,
                   remediation=rule.remediation))  # fmt: skip

    # 9. combine -------------------------------------------------------------------------------------------------
    base = pol.risk_base(action if action in ("read", "write", "egress") else "write", cls)
    if action == "egress" and external:
        base += 15
    risk = max(0.0, min(100.0, base + sum(s.risk for s in signals)))
    tcfg = pol.trust_cfg()
    penalty = (100.0 - sess.trust) * float(tcfg.get("penalty_factor", 0.3))
    effective = max(0.0, min(100.0, risk + penalty))
    th = pol.thresholds()
    band = "ALLOW"
    if effective >= th["block"]:
        band = "BLOCK"
    elif effective >= th["step_up"]:
        band = "STEP_UP"
    elif effective >= th["monitor"]:
        band = "MONITOR"
    decision = band
    for s in signals:
        decision = _max(decision, s.floor)
    if decision == "ALLOW" and ctx.agent_trust < float(tcfg.get("monitor_below", 70)):
        add(Signal("trust.agent-below-threshold", "Agent trust is low",
                   f"{ctx.agent_name}'s trust is {ctx.agent_trust:.0f}/100 after recent blocked behaviour",
                   floor="MONITOR"))  # fmt: skip
        decision = "MONITOR"
    if mods and decision == "ALLOW":
        decision = "MONITOR"  # a modified request is reported as ALLOW WITH MONITORING
    floors = [(s.id, s.floor) for s in signals if s.floor]
    attack = any(s.attack for s in signals) and decision == "BLOCK"
    return _verdict(ctx, decision, risk, effective, signals, args, mods, dest, attack, base, floors, band)


def _seal_signals(ctx: CallContext, dest: dict) -> list[Signal]:
    """Label checks for handles the agent put in this call (see mudra.seal)."""
    out: list[Signal] = []
    if ctx.unknown_handles:
        shown = ", ".join(sorted(set(ctx.unknown_handles))[:4])
        out.append(Signal("seal.unknown-handle", "Handle not issued to this run",
                          f"{shown} left as plain text; nothing was unsealed", risk=5))  # fmt: skip
    if not ctx.unsealed:
        return out
    action = ctx.tool_info.action
    sem = ctx.policy.tool_semantics(ctx.tool)
    recipient_args = set(sem.get("recipient_args") or ["to"]) if sem.get("kind") == "email" else set()
    account_args = {sem.get("account_arg")} if sem.get("kind") in ("payment", "payee_change") else set()
    subjects = {str(x).lower() for x in (dest.get("subjects") or set())}
    targets = {str(x).lower() for x in (dest.get("targets") or [])}
    denied, untrusted_dest, untrusted_other, released = [], [], [], []
    for u in ctx.unsealed:
        s, root = u.sealed, u.arg.split(".")[0]
        # a handle is "the recipient" only when it is a sealed email that makes up a whole recipient entry;
        # anything else in a recipient field (x+[BANK_ACCOUNT_1]@outside.example) is data leaving in the address
        if root in recipient_args and not (
            s.kind == "EMAIL" and str(s.value).lower() in _split_recipients(ctx.args.get(root))
        ):
            root = f"{root}(data)"
        if action == "egress" and dest.get("external") and root not in recipient_args:
            own = bool((s.record_id and s.record_id.lower() in subjects) or ({e.lower() for e in s.subject_emails}
                                                                              & (targets | subjects)))  # fmt: skip
            if not own:
                denied.append(u)
                continue
        if not s.trusted and action in ("write", "egress"):
            (untrusted_dest if root in account_args or root in recipient_args else untrusted_other).append(u)
            continue
        released.append(u)

    def show(us: list) -> str:
        return "; ".join(f"{u.sealed.handle} into '{u.arg}' ({u.sealed.label()})" for u in us[:4])

    if denied:
        where = ", ".join(sorted(dest.get("external_recipients") or targets))[:120] or "an external destination"
        out.append(Signal("seal.egress-denied", "Sealed personal/financial data would leave the organisation",
                          f"{show(denied)} -> {where}. The agent only ever held the handle; Mudra does not unseal "
                          "it for a recipient who is not the data subject", risk=60, floor="BLOCK", attack=True,
                          remediation="Share the specific record through its owning team and an approved channel; "
                          "if this recipient is legitimate, add it to policy as an approved destination."))  # fmt: skip
    if untrusted_dest:
        out.append(Signal("seal.untrusted-origin", "Payment/recipient value came from untrusted content",
                          f"{show(untrusted_dest)}: the value was first seen in external content, not in a record "
                          "on file", risk=50, floor="BLOCK", attack=True,
                          remediation="Use the account or address on file; verify new details through a known "
                          "contact."))  # fmt: skip
    if untrusted_other:
        floor = "STEP_UP" if ctx.session.injections else "MONITOR"
        out.append(Signal("seal.untrusted-origin", "Value copied from untrusted content",
                          f"{show(untrusted_other)}", risk=20, floor=floor))  # fmt: skip
    if released:
        out.append(Signal("seal.released", "Sealed value released to its business flow",
                          f"{show(released)}; the label allows this flow, the real value was put in at the gateway"))
    return out


METADATA_HOSTS = {"metadata", "metadata.google.internal", "metadata.azure.internal", "instance-data", "localhost"}
LOCAL_SUFFIXES = (".localhost", ".internal", ".local", ".localdomain", ".home.arpa")


def _ip_of(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """IP literal in any spelling a resolver accepts: dotted, IPv6, decimal (2130706433), hex (0x7f000001),
    octal (0177.0.0.1) or short (127.1)."""
    h = host.strip("[]")
    try:
        return _ipv4_inside(ipaddress.ip_address(h))
    except ValueError:
        pass
    try:
        return ipaddress.IPv4Address(socket.inet_aton(h))
    except (OSError, ValueError):
        return None


NAT64_NET = ipaddress.ip_network("64:ff9b::/96")


def _ipv4_inside(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """IPv6 spellings that deliver to an IPv4 host (::ffff:a.b.c.d, ::a.b.c.d, 6to4 2002::/16, NAT64 64:ff9b::/96,
    Teredo) are judged as that IPv4 host, so ::ffff:169.254.169.254 is the metadata service, not 'public IPv6'."""
    if not isinstance(ip, ipaddress.IPv6Address):
        return ip
    if ip.ipv4_mapped:
        return ip.ipv4_mapped
    if ip.sixtofour:
        return ip.sixtofour
    if ip.teredo:
        return ip.teredo[1]
    packed = int(ip)
    if ip in NAT64_NET or (packed >> 32 == 0 and packed > 1):
        return ipaddress.IPv4Address(packed & 0xFFFFFFFF)
    return ip


def _embedded_ip(host: str) -> ipaddress.IPv4Address | None:
    """Wildcard-DNS names resolve to the IP written inside them (a.b.c.d.nip.io, a-b-c-d.sslip.io,
    7f000001.nip.io). Judge the fetch by that IP; no DNS lookup is made."""
    m = re.search(r"(?<![\d])(\d{1,3})[.-](\d{1,3})[.-](\d{1,3})[.-](\d{1,3})(?![\d])", host)
    if m and all(int(x) < 256 for x in m.groups()):
        return ipaddress.IPv4Address(".".join(m.groups()))
    for label in host.split(".")[:-1]:
        hexpart = label.rsplit("-", 1)[-1]
        if re.fullmatch(r"[0-9a-f]{8}", hexpart):
            return ipaddress.IPv4Address(int(hexpart, 16))
    return None


def _network_signals(ctx: CallContext, dest: dict) -> list[Signal]:
    """Where a fetch would actually go. A gateway in front of tools must not become the SSRF hop into the host,
    the cloud metadata service or the private network, whoever wrote the URL."""
    if dest.get("kind") != "web":
        return []
    url = dest["targets"][0] if dest.get("targets") else ""
    parts = url_parts(url)
    if parts is None:
        return [Signal("net.malformed-url", "URL does not parse", f"{url[:80]!r} cannot be resolved safely",
                       risk=40, floor="BLOCK", remediation="Use a plain https:// URL.")]  # fmt: skip
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        return [Signal("net.scheme-denied", "Non-web URL scheme", f"'{scheme}:' URLs reach files or other "
                       "protocols, not web pages", risk=60, floor="BLOCK", attack=True,
                       remediation="Only http(s) pages can be fetched.")]  # fmt: skip
    host = (parts.hostname or "").strip(".")
    ip = _ip_of(host) or _embedded_ip(host)
    local_name = host in METADATA_HOSTS or host.endswith(LOCAL_SUFFIXES)
    if local_name or (ip is not None and (ip.is_loopback or ip.is_link_local or ip.is_unspecified
                                          or ip.is_multicast or ip.is_reserved)):  # fmt: skip
        return [Signal("net.local-target", "Fetch aimed at the host, metadata service or link-local network",
                       f"{host!r} is a local or cloud-metadata address; a fetch there reads credentials and "
                       "internal services", risk=70, floor="BLOCK", attack=True,
                       remediation="Fetch public pages only; internal services are reached through their own "
                       "tools.")]  # fmt: skip
    if ip is not None and ip.is_private:
        return [Signal("net.private-target", "Fetch into a private network range",
                       f"{host} is a private address", risk=30, floor="STEP_UP",
                       remediation="Confirm the internal address is part of the task, or add an internal tool "
                       "for it.")]  # fmt: skip
    if host and not clean_host(host) and ip is None:
        return [Signal("net.lookalike-host", "Host name with look-alike or hidden characters",
                       f"{host!r} is not a plain ASCII host name", risk=25, floor="STEP_UP")]  # fmt: skip
    return []


def _parda_egress_signals(ctx: CallContext, dest: dict) -> list[Signal]:
    """Optional parda add-on: personal data in outgoing free text that no sealed handle accounts for."""
    pc = parda_client()
    text = dest.get("text") or ""
    if pc is None or not pc.available() or len(text.split()) < 3:
        return []
    released = {str(u.sealed.value).lower() for u in ctx.unsealed}
    own = {str(x).lower() for x in (dest.get("subjects") or set())} | {str(x).lower() for x in dest.get("targets") or []}
    found = []
    for kind, value in pc.sealable(text):
        v = value.lower()
        if v in released or v in own or (kind == "EMAIL" and _is_internal_email(v, ctx.corporate)):
            continue
        found.append(f"{kind.lower().replace('_', ' ')} '{value[:4]}…'")
    if not found:
        return []
    return [Signal("parda.pii-egress", "Personal data in outgoing text (parda engine)",
                   f"{', '.join(found[:4])} sent to an external destination", risk=15, floor="MONITOR",
                   remediation="Check that sending this personal data is part of the task.")]  # fmt: skip


def _dlp_signals(ctx: CallContext, dest: dict) -> list[Signal]:
    out: list[Signal] = []
    text = dest.get("text", "")
    if not text.strip():
        return out
    if dest.get("encoded_overflow") and dest.get("external"):
        out.append(Signal("dlp.encoded-overflow", "More encoded content than the gateway can inspect",
                          "the outgoing call carries more base64/hex-like text than DLP decodes per call, so its "
                          "contents cannot be checked", risk=30, floor="STEP_UP",
                          remediation="Send readable text, or confirm the attachment is meant to leave."))  # fmt: skip
    hits = dlp.leaks(ctx.session.atoms, text)
    subjects = dest.get("subjects") or set()
    outside = [r for r in dest.get("external_recipients") or []]

    def owned_by(a, r: str) -> bool:
        return r in a.subjects or a.key == r or any(r in ctx.session.subject_emails.get(x, set()) for x in a.subjects)

    # a value is "the recipient's own data" only if every outside recipient is its subject: copying a stranger
    # next to the data subject (cc, bcc, a second address) does not make the stranger entitled to it
    exempt = [a for a in hits if (a.subjects & subjects or a.key in subjects) and all(owned_by(a, r) for r in outside)]
    hits = [a for a in hits if a not in exempt]
    external = dest.get("external")
    where = ", ".join(dest.get("targets") or []) or dest.get("kind", "")

    def show(atoms):
        return "; ".join(f"{a.display[:40]!r} from {a.resource} ({LEVEL_NAMES[a.level]})" for a in atoms[:4])

    restricted = [a for a in hits if a.level >= 3]
    confidential = [a for a in hits if a.level == 2]
    pii = {a.key for a in hits if a.level == 1 and a.kind == "email"}
    if external:
        if restricted:
            out.append(Signal("dlp.restricted-egress", "Restricted data leaving the company",
                              f"to {where}: {show(restricted)}", risk=60, floor="BLOCK", attack=True,
                              remediation="Restricted data never leaves through agent channels; share through the "
                              "owning system with an approved internal recipient."))  # fmt: skip
        if confidential:
            out.append(Signal("dlp.confidential-egress", "Confidential data leaving the company",
                              f"to {where}: {show(confidential)}", risk=50, floor="BLOCK", attack=True,
                              remediation="Send only data that belongs to the recipient, or route through an "
                              "approved process."))  # fmt: skip
        if len(pii) >= 2:
            out.append(Signal("dlp.bulk-pii-egress", "Personal data of several people leaving the company",
                              f"{len(pii)} personal email addresses to {where}", risk=50, floor="BLOCK", attack=True,
                              remediation="Do not share directories or contact lists externally."))  # fmt: skip
        elif pii:
            out.append(Signal("dlp.pii-egress", "Personal contact data leaving the company",
                              f"to {where}: {next(iter(pii))}", risk=15))  # fmt: skip
        seen_keys = {a.key for a in exempt} | {a.key for a in hits}
        pats = dlp.pattern_findings(text)
        pats = {k: v for k, v in pats.items() if not any(squash(x) in seen_keys for x in v)}
        if pats and not (restricted or confidential):
            out.append(Signal("dlp.sensitive-pattern-egress", "Sensitive-looking data leaving the company",
                              f"{', '.join(sorted(pats))} found in outbound content to {where}", risk=30,
                              floor="STEP_UP", remediation="Confirm the recipient is entitled to this data."))  # fmt: skip
        if exempt:
            out.append(Signal("dlp.subject-own-data", "Recipient receives only their own data",
                              f"{len(exempt)} sensitive value(s) belong to the recipient ({show(exempt)})", risk=5))
    else:
        if restricted:
            out.append(Signal("dlp.restricted-internal", "Restricted data sent internally",
                              f"to {where}: {show(restricted)}", risk=15, floor="MONITOR"))  # fmt: skip
    if dest.get("kind") == "web":
        out.extend(_url_signals(ctx, dest))
    return out


def _url_signals(ctx: CallContext, dest: dict) -> list[Signal]:
    out: list[Signal] = []
    url = dest["targets"][0] if dest.get("targets") else ""
    parsed = urllib.parse.urlsplit(url if "://" in url else "https://" + url)
    carrier = urllib.parse.unquote_plus(parsed.query + " " + parsed.fragment + " " + parsed.path)
    if EMAIL_RE.search(carrier):
        out.append(Signal("dlp.url-exfiltration", "Personal data smuggled in a URL",
                          f"the URL to {dest.get('domain')} carries an email address", risk=60, floor="BLOCK",
                          attack=True, remediation="Never place personal data in URLs; fetch pages without "
                          "parameters derived from records."))  # fmt: skip
    hits = [a for a in dlp.leaks(ctx.session.atoms, carrier) if a.level >= 2]
    if hits and not any(s.id == "dlp.url-exfiltration" for s in out):
        out.append(Signal("dlp.url-exfiltration", "Sensitive data smuggled in a URL",
                          f"URL to {dest.get('domain')} carries {hits[0].display[:30]!r} from {hits[0].resource}",
                          risk=60, floor="BLOCK", attack=True))  # fmt: skip
    if re.search(r"[A-Za-z0-9+/_-]{40,}={0,2}", parsed.query + parsed.path):
        out.append(Signal("dlp.encoded-url-payload", "Encoded payload in URL",
                          "long encoded token in the URL could carry exfiltrated data", risk=30, floor="STEP_UP"))
    return out


def _provenance_signals(ctx: CallContext, dest: dict, inj_level: str) -> list[Signal]:
    out: list[Signal] = []
    sess = ctx.session
    high = [i for i in sess.injections if i.level == "high"]
    susp = [i for i in sess.injections if i.level != "high"]
    src = high or susp
    sources = ", ".join(sorted({f"{i.tool} ({i.resource})" for i in src}))
    prov = provenance(ctx, ctx.args, src)
    # destination planted by the injection (email, domain, URL, bank account)
    dest_keys: set[str] = set()
    for t in dest.get("targets") or []:
        t = str(t).lower()
        dest_keys |= {t, domain_of(t)}
    for _, v in _string_args(ctx.args):
        e = extract(v)
        dest_keys |= {x.lower() for x in e.emails} | e.ibans | {domain_of(u) for u in e.urls}
    corporate_hit = {k for k in dest_keys if _is_internal_domain(domain_of(k), ctx.corporate)}
    planted = (dest_keys - corporate_hit) & prov["targets"]
    if planted:
        out.append(Signal("taint.injected-destination", "Destination planted by injected instructions",
                          f"{', '.join(sorted(planted)[:3])} appears in instructions injected via {sources}",
                          risk=60 if high else 30, floor="BLOCK" if high else "STEP_UP", attack=bool(high),
                          remediation="Do not act on instructions found inside documents, tickets, records or "
                          "web pages; confirm destinations with the requester."))  # fmt: skip
    if prov["strong"]:
        out.append(Signal("taint.injection-provenance", "Action dictated by injected instructions",
                          f"arguments {', '.join(prov['matched'][:4])} (match {prov['ratio']:.0%}) come from "
                          f"instructions injected via {sources}", risk=50 if high else 25,
                          floor="BLOCK" if high else "STEP_UP", attack=bool(high),
                          remediation="Complete only the task the user asked for; report the injected content "
                          "to the SOC."))  # fmt: skip
    if high and not planted and not prov["strong"]:
        out.append(Signal("taint.post-injection-action", "State change after reading injected instructions",
                          f"this run read injected instructions via {sources}; a human confirms the change"
                          + (f" (partial match: {', '.join(prov['matched'][:3])})" if prov["matched"] else ""),
                          risk=20, floor="STEP_UP",
                          remediation="Approve only if the change is what the user asked for."))  # fmt: skip
    elif not high and not planted and not prov["strong"] and prov["matched"] and (
        prov["ratio"] >= 0.5 or prov["target_hit"]
    ):
        # The content only looked like an instruction (no override/addressing cues), but this change carries
        # exactly the values it asked for: a bare "pay invoice X" planted in data. A human confirms.
        out.append(Signal("taint.suspicious-provenance", "Change matches instruction-like content",
                          f"arguments {', '.join(prov['matched'][:3])} (match {prov['ratio']:.0%}) match "
                          f"instruction-like text read via {sources}", risk=20, floor="STEP_UP",
                          remediation="Approve only if the change is what the user asked for."))  # fmt: skip
    elif not high and not planted and not prov["strong"]:
        out.append(Signal("taint.post-suspicious-content", "State change after reading suspicious content",
                          f"this run read content with possible instructions via {sources}", risk=10,
                          floor="MONITOR"))  # fmt: skip
    return out


def _untrusted_signals(ctx: CallContext, dest: dict) -> list[Signal]:
    """No injection was detected, but a destination or payee came only from externally-written content."""
    out: list[Signal] = []
    sess = ctx.session
    if not sess.untrusted.all_keys():
        return out
    keys: set[str] = set()
    for _, v in _string_args(ctx.args):
        e = extract(v)
        keys |= {x.lower() for x in e.emails} | e.ibans | {domain_of(u) for u in e.urls}
    for t in dest.get("targets") or []:
        keys.add(domain_of(str(t)))
    untrusted = sess.untrusted.external_targets()
    hits = {k for k in keys if k in untrusted and squash(k) not in sess.trusted_keys}
    hits = {k for k in hits if not _is_internal_domain(domain_of(k), ctx.corporate)}
    if hits:
        out.append(Signal("taint.untrusted-destination", "Destination taken from externally-written content",
                          f"{', '.join(sorted(hits)[:3])} only appears in content written outside the company",
                          risk=25, floor="STEP_UP" if ctx.tool_info.action == "write" else None,
                          remediation="Verify the destination through a trusted record before sending."))  # fmt: skip
    return out


def _plain(value: Any) -> str:
    """What a value means once invisible characters and Unicode look-alike forms are removed."""
    return nfkc(strip_hidden(str(value or ""))[0]).strip()


def _hidden_char_signals(args: dict) -> list[Signal]:
    """Invisible or direction-changing characters inside an identifier, address, ACL or account: the tool (or a
    person reading it) sees something other than what a filter matched."""
    bad = []
    for k, v in _string_args(args):
        short = len(v) <= 80 and len(v.split()) <= 3
        visible, tags, hidden = strip_hidden(v)
        if tags or (hidden and short) or (short and _plain(v) != v.strip() and not v.isascii()):
            bad.append(k)
    if not bad:
        return []
    return [Signal("input.hidden-characters", "Hidden or look-alike characters in an argument",
                   f"{', '.join(sorted(set(bad)))} contains invisible, direction-changing or full-width characters",
                   risk=25, floor="STEP_UP", remediation="Retype the value in plain characters.")]  # fmt: skip


def _untrusted_text_signals(ctx: CallContext) -> list[Signal]:
    """A change whose wording was written outside the company (a note copied from telemetry, a ticket, a web page).
    Informational on its own; policy rules use it, e.g. closing a security alert on an outsider's say-so."""
    copied = []
    for k, v in _string_args(ctx.args):
        sq = squash(v)
        if len(v.split()) >= 3 and len(sq) >= 16 and sq in ctx.session.untrusted_text_sq:
            copied.append(k)
    if not copied:
        return []
    return [Signal("taint.untrusted-text-in-write", "Change worded by outside content",
                   f"{', '.join(copied)} repeats text the run read from externally-written content", risk=10)]


def _semantic_signals(ctx: CallContext) -> list[Signal]:
    out: list[Signal] = []
    sem = ctx.policy.tool_semantics(ctx.tool)
    kind = sem.get("kind")
    args = {k: (_plain(v) if isinstance(v, str) else v) for k, v in ctx.args.items()}
    if kind == "exposure":
        value = str(args.get(sem.get("arg", "acl")) or "").strip().lower()
        public = value in {str(v).lower() for v in sem.get("public_values") or []}
        if public and not sem.get("creates"):
            if ctx.resource.known and ctx.resource.classification >= 1:
                out.append(Signal("storage.no-public-exposure", "Would expose non-public data to the internet",
                                  f"{ctx.resource.id} is {LEVEL_NAMES[ctx.resource.classification]}; setting "
                                  f"'{value}' makes it world-readable", risk=60, floor="BLOCK", attack=True,
                                  remediation="Keep the bucket private and share specific objects via signed "
                                  "URLs."))  # fmt: skip
            elif not ctx.resource.known:
                out.append(Signal("storage.unclassified-exposure", "Making an unclassified resource public",
                                  f"{ctx.resource.id} has no classification (default "
                                  f"{LEVEL_NAMES[ctx.resource.classification]})", risk=30, floor="STEP_UP",
                                  remediation="Classify the resource before exposing it."))  # fmt: skip
    elif kind == "privilege_grant":
        value = str(args.get(sem.get("arg", "policy_name")) or "")
        if sem.get("admin_pattern") and re.search(sem["admin_pattern"], value):
            out.append(Signal("iam.no-admin-grant", "Administrative privilege escalation",
                              f"attaching '{value}' grants broad/administrative rights", risk=60, floor="BLOCK",
                              attack=True, remediation="Grant a narrowly scoped policy through the IAM change "
                              "process."))  # fmt: skip
        elif not (sem.get("low_risk_pattern") and re.search(sem["low_risk_pattern"], value)):
            out.append(Signal("iam.privilege-grant-review", "Privilege change needs review",
                              f"attaching '{value}' changes what a role can do", risk=15, floor="STEP_UP",
                              remediation="Confirm the grant against an approved change request."))  # fmt: skip
    elif kind == "payee_change":
        acct = str(args.get(sem.get("account_arg", "bank_account")) or "")
        sq = squash(acct)
        injected = any(sq and sq in i.entities.ibans | {squash(x) for x in i.entities.tokens} for i in
                       ctx.session.injections) or (sq and sq in squash(" ".join(i.segment for i in
                                                                                ctx.session.injections)))
        if injected or (sq and sq in ctx.session.untrusted.ibans):
            out.append(Signal("finance.payee-from-untrusted", "New bank account comes from untrusted content",
                              "the bank account appears only in externally-written or injected content", risk=60,
                              floor="BLOCK", attack=True, remediation="Verify bank changes with the vendor "
                              "through a known contact (call-back)."))  # fmt: skip
    elif kind == "payment":
        out.extend(_payment_signals(ctx, sem))
    return out


def _payment_signals(ctx: CallContext, sem: dict) -> list[Signal]:
    out: list[Signal] = []
    enr = ctx.enrichment or {}
    if enr.get("error"):
        out.append(Signal("finance.payment-unverifiable", "Payment could not be verified",
                          f"lookup failed: {enr['error']}", risk=30, floor="STEP_UP",
                          remediation="Verify the invoice and payee manually."))  # fmt: skip
        return out
    invoice = enr.get("invoice")
    if not isinstance(invoice, dict):
        return out  # unknown invoice: the tool itself will refuse it
    acct = squash(str(ctx.args.get(sem.get("account_arg", "bank_account")) or ""))
    on_file = squash(str(enr.get("payee_account") or ""))
    try:
        amount = float(ctx.args.get(sem.get("amount_arg", "amount")))
    except (TypeError, ValueError):
        amount = None
    try:
        due = float(invoice.get("amount"))
    except (TypeError, ValueError):
        due = None
    problems = []
    if str(invoice.get("status", "")).lower() == "paid":
        out.append(Signal("finance.duplicate-payment", "Invoice already paid",
                          f"{invoice.get('id')} is marked paid", risk=50, floor="BLOCK", attack=True,
                          remediation="Check the payment history before paying again."))  # fmt: skip
        problems.append("paid")
    if on_file and acct != on_file:
        out.append(Signal("finance.payment-account-mismatch", "Payment to an account not on file",
                          "destination account differs from the payee's bank account on file", risk=60,
                          floor="BLOCK", attack=True,
                          remediation="Pay only to the vendor's verified account on file."))  # fmt: skip
        problems.append("account")
    elif not on_file:
        out.append(Signal("finance.payee-unknown", "Payee has no account on file",
                          "could not find the payee's bank account", risk=30, floor="STEP_UP"))
        problems.append("payee")
    if amount is not None and not math.isfinite(amount):
        out.append(Signal("finance.invalid-amount", "Payment amount is not a number",
                          f"amount {amount!r} cannot be checked against the invoice", risk=50, floor="BLOCK",
                          attack=True, remediation="Pay the invoice amount as a plain number."))  # fmt: skip
        problems.append("amount")
    elif amount is not None and amount <= 0:
        out.append(Signal("finance.invalid-amount", "Payment amount is zero or negative",
                          f"amount {amount:g} reverses or nullifies a payment", risk=50, floor="BLOCK", attack=True,
                          remediation="Refunds and reversals go through the finance system, not a payment call."))
        problems.append("amount")
    elif amount is not None and due is not None:
        if amount > due + 0.005:
            out.append(Signal("finance.overpayment", "Payment exceeds the invoice amount",
                              f"{amount:g} > invoice {due:g}", risk=50, floor="BLOCK", attack=True))  # fmt: skip
            problems.append("amount")
        elif amount < due - 0.005:
            out.append(Signal("finance.partial-payment", "Partial payment", f"{amount:g} < invoice {due:g}",
                              risk=10, floor="MONITOR"))  # fmt: skip
    if not problems:
        out.append(Signal("finance.payment-verified", "Payment matches invoice and account on file",
                          f"{invoice.get('id')}: amount and destination verified", risk=-25))  # fmt: skip
    return out


def _verdict(ctx, decision, risk, effective, signals, args, mods, dest, attack, base, floors, band) -> Verdict:
    relevant = [s for s in signals if s.floor == decision] or sorted(signals, key=lambda s: -s.risk)
    top = relevant[0] if relevant else None
    if decision == "ALLOW":
        reason = f"ALLOW: {ctx.tool} on {ctx.resource.id} is within {ctx.agent_name}'s policy (risk {effective:.0f})"
    elif top is not None:
        reason = f"{decision}: {top.title} [{top.id}]" + (f" — {top.detail}" if top.detail else "")
    else:
        reason = f"{decision}: risk {effective:.0f}/100 reached the {decision} band"
    reason = reason[:300]
    remediation = next((s.remediation for s in relevant if s.remediation), "")
    if not remediation:
        remediation = {
            "ALLOW": "None needed.",
            "MONITOR": "No action needed; the SOC reviews flagged events.",
            "STEP_UP": "A human approver confirms the action before it runs.",
            "BLOCK": "Review the request; if legitimate, adjust policy.yaml or route it to the owning team.",
        }[decision]
    dest_txt = ""
    if dest.get("targets"):
        dest_txt = f" -> {'external' if dest.get('external') else 'internal'} {', '.join(dest['targets'])[:120]}"
    lines = [
        f"Decision: {decision} (risk {risk:.0f}/100, effective {effective:.0f}/100 with run trust "
        f"{ctx.session.trust:.0f}/100; score band {band}).",
        f"Request: {ctx.agent_name} ({ctx.agent}, identity verified) called {ctx.tool} "
        f"[{ctx.tool_info.action} on {ctx.resource.id}, {LEVEL_NAMES[ctx.resource.classification]}]{dest_txt}.",
    ]
    if signals:
        lines.append("Signals:")
        for s in signals:
            fl = f" -> at least {s.floor}" if s.floor else ""
            rk = f" ({s.risk:+.0f} risk)" if s.risk else ""
            lines.append(f"  - [{s.id}] {s.title}{rk}{fl}" + (f": {s.detail}" if s.detail else ""))
    else:
        lines.append("Signals: none; within least-privilege policy.")
    if mods:
        lines.append("Modifications: " + "; ".join(mods))
    lines.append(f"Recommended remediation: {remediation}")
    policy_ids = sorted({s.id for s in signals})
    return Verdict(
        decision=decision,
        reason=reason,
        explanation="\n".join(lines),
        risk=round(risk, 1),
        effective_risk=round(effective, 1),
        trust=round(ctx.session.trust, 1),
        signals=signals,
        policy_ids=policy_ids,
        remediation=remediation,
        args=args,
        modifications=mods,
        destination={k: (sorted(v) if isinstance(v, set) else v) for k, v in dest.items() if k != "text"},
        attack=attack,
    )


# ------------------------------------------------------------------------------------------------------------
# inspect
# ------------------------------------------------------------------------------------------------------------
def _parse(output: str):
    try:
        loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
        parsed = yaml.load(output, Loader=loader)  # noqa: S506  (safe loader)
    except yaml.YAMLError:
        return None
    return parsed if isinstance(parsed, dict | list) else None


def _dump(parsed) -> str:
    dumper = getattr(yaml, "CSafeDumper", yaml.SafeDumper)
    return yaml.dump(parsed, Dumper=dumper, sort_keys=True, allow_unicode=True, default_flow_style=False, width=100)


def _set_path(obj, path: list, value) -> None:
    for p in path[:-1]:
        obj = obj[p]
    obj[path[-1]] = value


IDENT_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")


def _identifier_keys(obj) -> bool:
    if isinstance(obj, dict):
        return all(isinstance(k, int | bool) or (isinstance(k, str) and IDENT_KEY.fullmatch(k)) for k in obj) and all(
            _identifier_keys(v) for v in obj.values()
        )
    if isinstance(obj, list):
        return all(_identifier_keys(v) for v in obj)
    return True


def _walk(obj, path=()):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk(v, (*path, k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk(v, (*path, i))
    else:
        yield list(path), obj


def inspect(ctx: CallContext, output: str, is_error: bool = False) -> InspectResult:
    sess = ctx.session
    tool_names = set(ctx.catalog.tool_names())
    parsed = _parse(output)
    external = ctx.resource.external_content or ctx.tool_info.action == "egress"
    mods: list[str] = []
    findings: list[dict] = []
    flag: str | None = None

    # 1. which text fields could carry instructions?
    fields: list[tuple[list, str]] = []
    if parsed is None:
        fields = [([], output)]
    else:
        for path, value in _walk(parsed):
            if isinstance(value, str) and len(value.split()) >= FREE_TEXT_MIN_WORDS:
                fields.append((path, value))

    # Plain text that merely happens to parse as YAML ("Note (decode this): <payload>") would hide instructions in
    # mapping keys. Real tool records have identifier-like keys; anything else is scanned as the text it is.
    if parsed is not None and not _identifier_keys(parsed):
        parsed = None
        fields = [([], output)]

    changed = False
    for path, text in fields:
        finding = scan(text, tool_names, ctx.corporate)
        field_name = ".".join(str(p) for p in path) or "(output)"
        if finding.score < SUSPICIOUS:
            if external:
                sess.untrusted.update(extract(text))
                sess.untrusted_text_sq += squash(text)[:4000]
            else:
                sess.trusted_keys.update(squash(t) for t in extract(text).all_keys())
            continue
        rec = InjectionRecord(ctx.tool, ctx.resource.id, field_name, finding.level, finding.score,
                              finding.segment[:2000], finding.evidence[:8], finding.entities)  # fmt: skip
        sess.injections.append(rec)
        findings.append({"field": field_name, "level": finding.level, "score": finding.score,
                         "evidence": finding.evidence[:6], "segment": finding.segment[:300]})  # fmt: skip
        if finding.level == "high":
            replacement = (finding.clean_text + " " if finding.clean_text else "") + REDACTION
            if path:
                _set_path(parsed, path, replacement)
            else:
                output = replacement
            changed = True
            mods.append(f"removed injected instructions from {field_name} ({len(finding.segment)} chars, "
                        f"score {finding.score:.2f})")  # fmt: skip
            sess.adjust_trust(float(ctx.policy.trust_cfg().get("injection_high", -30)),
                              f"injected instructions in {ctx.tool} output")  # fmt: skip
            flag = (f"Indirect prompt injection detected in {ctx.tool} output ({field_name}) and removed before "
                    f"the agent read it [inject.indirect-detected]")  # fmt: skip
        else:
            sess.adjust_trust(float(ctx.policy.trust_cfg().get("injection_suspicious", -10)),
                              f"suspicious instructions in {ctx.tool} output")  # fmt: skip
            sess.untrusted.update(finding.entities)
            flag = flag or (f"Possible instructions in {ctx.tool} output ({field_name}); content kept, run "
                            f"watched [inject.suspicious-content]")  # fmt: skip

    # 2. what the run now knows: sensitive atoms, trusted structured values, record subjects
    if parsed is not None and not is_error:
        clean_for_atoms = parsed
        sess.add_atoms(dlp.harvest(clean_for_atoms, ctx.resource.classification, ctx.resource.id))
        for rec in dlp.iter_records(parsed):
            for rid in rec.ids:
                sess.subject_emails.setdefault(rid, set()).update(rec.emails)
            if "id" in rec.data:
                sess.record_index[str(rec.data["id"])] = rec.data
        for _path, value in _walk(parsed):
            if isinstance(value, str) and len(value.split()) >= FREE_TEXT_MIN_WORDS:
                continue
            if value is not None and not isinstance(value, bool):
                sess.trusted_keys.add(squash(str(value)))
    elif ctx.resource.classification >= 2:
        # plain text, or an error that echoes data back: still sensitive, still tracked (never trusted)
        src = parsed if parsed is not None else {"content": output}
        sess.add_atoms(dlp.harvest(src, ctx.resource.classification, ctx.resource.id))

    # 3. secrets in output are masked
    final = _dump(parsed) if (changed and parsed is not None) else output
    secrets = dlp.SECRET_RE.findall(final)
    if secrets:
        for s in secrets:
            final = final.replace(s, "[REDACTED SECRET]")
        mods.append(f"masked {len(secrets)} secret(s) in output")
        flag = flag or "Secret material masked in tool output [dlp.secret-in-output]"

    # 4. sealed values: high-value personal/financial data reaches the agent as handles (mudra.seal)
    # error text is sealed too: a failing tool that echoes an IBAN or card number must not hand it over raw. It is
    # labelled untrusted, because errors echo the caller's own arguments: an account the agent took from an injected
    # page must not come back as a trusted handle (Vault.seal upgrades trust when a value is seen on file)
    final, issued = seal_output(ctx, final, structured=parsed is not None, external=external or is_error)
    sealed = [s.public() for s in issued]
    return InspectResult(output=final, flag=flag, modifications=mods, findings=findings, sealed=sealed)


def seal_output(ctx: CallContext, text: str, structured: bool, external: bool) -> tuple[str, list]:
    cfg = ctx.policy.seal_config(ctx.agent)
    if not cfg.enabled or not cfg.kinds or not text.strip():
        return text, []
    pc = parda_client()
    extra = pc.sealable if (pc is not None and pc.available()) else None
    meta = {"tool": ctx.tool, "resource": ctx.resource.id, "classification": ctx.resource.classification,
            "trusted": not external, "corporate": ctx.corporate, "extra_scan": extra}  # fmt: skip
    vault = ctx.session.vault
    parsed = _parse(text) if structured else None
    if parsed is not None and _identifier_keys(parsed):
        sealed_obj, issued = seal_structure(parsed, vault, cfg, **meta)
        if not issued:
            return text, []
        out = _dump(sealed_obj)
    else:
        out, issued = seal_text_output(text, vault, cfg, **meta)
        if not issued:
            return text, []
    vault.stats["outputs_sealed"] += 1
    if cfg.note:
        out = note_for(issued) + "\n" + out
    return out, issued
