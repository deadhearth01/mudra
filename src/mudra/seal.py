"""Sealed values (मुद्रा, "seal"): the agent reasons with handles, only Mudra can break the seal.

Tool outputs reach the agent with high-value personal and financial data replaced by handles such as
``[BANK_ACCOUNT_1]``. The real value stays in a per-run vault together with a label: which tool and resource it
came from, its classification, whether that source is trusted (a structured internal record) or untrusted
(external content), and whose data it is. When the agent later puts a handle in a tool argument, Mudra
substitutes the real value *only if the label allows that flow*; every other check then runs on the real values.

Why a handle and not plain redaction:

* **data minimisation**: the model (and whoever hosts it) never holds the raw value, so it cannot leak, encode,
  spell out or paraphrase what it never saw: the classic DLP bypasses do not apply to sealed values;
* **exact provenance**: a handle is a certificate of origin. A bank account that came from a web page is
  labelled *untrusted* and cannot silently become a payment destination; no fuzzy matching is needed;
* **capability**: unsealing is the enforcement point. A Confidential value is released to the business flow it
  belongs to (pay the vendor on file, email the data subject) and nowhere else.

Names, titles, amounts and statuses stay visible: the agent must reason and answer with them. What is sealed is
configured per agent in policy.yaml (``sealing`` and each agent's ``reveal`` list).

The design follows CaMeL (Debenedetti et al., 2025) and FIDES (Costa et al., 2025), which attach provenance
and confidentiality labels to values inside a re-architected agent. Mudra applies the same idea at the MCP
gateway, so it works for an unmodified agent and model. Handle format, checksum validators and tolerant restore
follow the author's earlier project parda (https://github.com/deadhearth01/parda).
"""

from __future__ import annotations

import copy
import re
import threading
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from mudra.detect.entities import EMAIL_RE, domain_of

# ---------------------------------------------------------------------------------------------------------------
# what counts as sealable
# ---------------------------------------------------------------------------------------------------------------
KINDS = ("BANK_ACCOUNT", "CARD", "NATIONAL_ID", "SALARY", "DOB", "PHONE", "EMAIL", "ADDRESS")
DEFAULT_KINDS = KINDS

# Field names that carry a sealable value in structured records (matched on the normalised key).
KEY_KINDS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"(?:^|_)(?:iban|bank_?account|account_?(?:no|number)|acct_?(?:no|number)?|routing_?number|"
                r"sort_?code|swift(?:_?code)?|bic|upi(?:_?id)?|ifsc)(?:$|_)"), "BANK_ACCOUNT"),  # fmt: skip
    (re.compile(r"(?:^|_)(?:card_?number|credit_?card|debit_?card|card|pan_?number)(?:$|_)"), "CARD"),
    (re.compile(r"(?:^|_)(?:ssn|social_?security(?:_?number)?|national_?id|aadhaar|passport(?:_?(?:no|number))?|"
                r"tax_?id|tin|nino|pan|voter_?id|driving_?licen[cs]e)(?:$|_)"), "NATIONAL_ID"),  # fmt: skip
    (re.compile(r"(?:^|_)(?:salary|base_?salary|compensation|annual_?pay|pay_?rate|wage|ctc)(?:$|_)"), "SALARY"),
    (re.compile(r"(?:^|_)(?:dob|date_?of_?birth|birth_?date|birthday)(?:$|_)"), "DOB"),
    (re.compile(r"(?:^|_)(?:phone|phone_?number|mobile|cell|telephone|tel)(?:$|_)"), "PHONE"),
    (re.compile(r"(?:^|_)(?:email|e_?mail|email_?address|personal_?email|contact_?email)(?:$|_)"), "EMAIL"),
    (re.compile(r"(?:^|_)(?:home_?address|address|street_?address|residential_?address|postal_?address)(?:$|_)"),
     "ADDRESS"),  # fmt: skip
]

# Value patterns that are sealed wherever they appear, including free text (validated to avoid false hits).
IBAN_SHAPE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{2,4}){3,8}\b")
CARD_SHAPE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
SSN_SHAPE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
AADHAAR_SHAPE = re.compile(r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b")
PHONE_SHAPE = re.compile(r"(?<![\w+])\+\d{1,3}[ .-]?(?:\(\d{1,4}\)[ .-]?)?\d{2,5}(?:[ .-]?\d{2,5}){1,4}\b")


def _iban_ok(raw: str) -> bool:
    s = raw.replace(" ", "").upper()
    if not (15 <= len(s) <= 34):
        return False
    digits = "".join(str(int(ch, 36)) for ch in s[4:] + s[:4])
    return int(digits) % 97 == 1


def _iban_like(raw: str) -> bool:
    """Shape of an IBAN with enough digits: also seals checksum-invalid (forged) accounts in untrusted text."""
    s = raw.replace(" ", "")
    return 15 <= len(s) <= 34 and sum(c.isdigit() for c in s) >= 10


def _luhn_ok(raw: str) -> bool:
    ds = [int(c) for c in raw if c.isdigit()]
    if not 13 <= len(ds) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(ds)):
        if i % 2:
            d *= 2
            d -= 9 if d > 9 else 0
        total += d
    return total % 10 == 0


_VD = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
       [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
       [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
       [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]  # fmt: skip
_VP = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
       [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
       [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]  # fmt: skip


def _verhoeff_ok(raw: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed([d for d in raw if d.isdigit()])):
        c = _VD[c][_VP[i % 8][int(ch)]]
    return c == 0


def pattern_hits(text: str) -> list[tuple[str, str]]:
    """(kind, matched text) for validated sealable values inside free text."""
    hits: list[tuple[str, str]] = []
    for m in IBAN_SHAPE.finditer(text):
        if _iban_ok(m.group()) or _iban_like(m.group()):
            hits.append(("BANK_ACCOUNT", m.group()))
    for m in CARD_SHAPE.finditer(text):
        if _luhn_ok(m.group()) and not any(m.group() in h for _, h in hits):
            hits.append(("CARD", m.group()))
    for m in SSN_SHAPE.finditer(text):
        hits.append(("NATIONAL_ID", m.group()))
    for m in AADHAAR_SHAPE.finditer(text):
        if _verhoeff_ok(m.group()) and not any(m.group() in h for _, h in hits):
            hits.append(("NATIONAL_ID", m.group()))
    for m in PHONE_SHAPE.finditer(text):
        digits = sum(c.isdigit() for c in m.group())
        if 8 <= digits <= 15 and not any(m.group() in h or h in m.group() for _, h in hits):
            hits.append(("PHONE", m.group()))
    return hits


def key_kind(key: str) -> str | None:
    k = re.sub(r"[^a-z0-9]+", "_", str(key).lower()).strip("_")
    for rx, kind in KEY_KINDS:
        if rx.search(k):
            return kind
    return None


# ---------------------------------------------------------------------------------------------------------------
# the vault
# ---------------------------------------------------------------------------------------------------------------
@dataclass
class Sealed:
    handle: str
    kind: str
    value: Any
    tool: str
    resource: str
    classification: int
    trusted: bool
    field: str
    record_id: str | None = None
    subject_emails: frozenset[str] = frozenset()
    source: str = "key"  # key | pattern | parda

    def label(self) -> str:
        whose = f"{self.record_id}'s " if self.record_id else ""
        trust = "trusted record" if self.trusted else "UNTRUSTED external content"
        return f"{whose}{self.field}, read via {self.tool} from {self.resource} ({trust})"

    def public(self) -> dict:
        return {"handle": self.handle, "kind": self.kind, "tool": self.tool, "resource": self.resource,
                "field": self.field, "record": self.record_id, "trusted": self.trusted, "source": self.source}  # fmt: skip


@dataclass
class Use:
    sealed: Sealed
    arg: str  # argument name the handle was used in


_KIND_ALT = "|".join(k.replace("_", r"[\s_-]?") for k in KINDS)  # BANK_ACCOUNT ~ "bank account", "bank-account"
HANDLE_RE = re.compile(r"\[\s*(" + _KIND_ALT + r")[\s_-]*(\d{1,4})\s*\]", re.I)
BARE_HANDLE_RE = re.compile(r"(?<![\w\[])(" + "|".join(KINDS) + r")_(\d{1,4})(?![\w\]])")


def _norm_value(v: Any) -> str:
    return re.sub(r"\s+", "", str(v)).lower()


@dataclass
class Vault:
    """Per-run handle table. Same value and kind always get the same handle within a run."""

    by_handle: dict[str, Sealed] = field(default_factory=dict)
    by_value: dict[tuple[str, str], str] = field(default_factory=dict)
    counters: Counter = field(default_factory=Counter)
    stats: Counter = field(default_factory=Counter)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def seal(self, value: Any, kind: str, **meta) -> str:
        key = (kind, _norm_value(value))
        with self._lock:
            h = self.by_value.get(key)
            if h is not None:
                s = self.by_handle[h]
                if meta.get("trusted") and not s.trusted:  # seen again on file: the value is trustworthy
                    s.trusted = True
                    s.tool, s.resource, s.field = meta["tool"], meta["resource"], meta["field"]
                    s.record_id = meta.get("record_id") or s.record_id
                if meta.get("subject_emails"):
                    s.subject_emails = s.subject_emails | frozenset(meta["subject_emails"])
                return h
            self.counters[kind] += 1
            h = f"[{kind}_{self.counters[kind]}]"
            self.by_handle[h] = Sealed(handle=h, kind=kind, value=value, **meta)
            self.by_value[key] = h
            self.stats["sealed"] += 1
            return h

    def lookup(self, kind: str, num: str) -> Sealed | None:
        kind = re.sub(r"[\s_-]+", "_", kind.strip()).upper()
        return self.by_handle.get(f"[{kind}_{int(num)}]")

    # -- unsealing -------------------------------------------------------------------------------------------------
    def unseal_args(self, args: dict) -> tuple[dict, list[Use], list[str]]:
        """Replace handles in tool arguments by their real values. Returns (args, uses, unknown handles)."""
        uses: list[Use] = []
        unknown: list[str] = []

        def sub_text(text: str, arg: str) -> Any:
            whole = HANDLE_RE.fullmatch(text.strip()) or BARE_HANDLE_RE.fullmatch(text.strip())
            if whole:
                s = self.lookup(whole.group(1), whole.group(2))
                if s is not None:
                    uses.append(Use(s, arg))
                    return s.value  # keep the original type (a salary stays a number)
                unknown.append(text.strip())
                return text

            def repl(m: re.Match) -> str:
                s = self.lookup(m.group(1), m.group(2))
                if s is None:
                    unknown.append(m.group(0))
                    return m.group(0)
                uses.append(Use(s, arg))
                return str(s.value)

            out = HANDLE_RE.sub(repl, text)
            return BARE_HANDLE_RE.sub(repl, out)

        def walk(v: Any, arg: str) -> Any:
            if isinstance(v, str):
                return sub_text(v, arg) if ("[" in v or "_" in v) else v
            if isinstance(v, list):
                return [walk(x, arg) for x in v]
            if isinstance(v, dict):
                return {k: walk(x, f"{arg}.{k}") for k, x in v.items()}
            return v

        if not self.by_handle:
            return args, uses, unknown
        out = {k: walk(v, k) for k, v in args.items()}
        if uses:
            self.stats["unsealed"] += len(uses)
        return out, uses, unknown

    def redact(self, text: str) -> str:
        """Replace every sealed value of this run that appears in ``text`` by its handle (reasons, explanations)."""
        if not text or not self.by_handle:
            return text
        for s in sorted(self.by_handle.values(), key=lambda s: -len(str(s.value))):
            raw = str(s.value)
            if len(raw) >= 4 and raw in text:
                text = text.replace(raw, s.handle)
        return text

    def reseal(self, obj: Any, uses: list[Use]) -> Any:
        """Put handles back into a copy of forwarded arguments, so the audit log never stores sealed values."""
        pairs = sorted({(str(u.sealed.value), u.sealed.handle) for u in uses}, key=lambda p: -len(p[0]))

        def walk(v: Any) -> Any:
            if isinstance(v, str):
                for raw, h in pairs:
                    if raw:
                        v = v.replace(raw, h)
                return v
            if isinstance(v, list):
                return [walk(x) for x in v]
            if isinstance(v, dict):
                return {k: walk(x) for k, x in v.items()}
            if any(str(v) == raw for raw, _ in pairs):
                return next(h for raw, h in pairs if str(v) == raw)
            return v

        return walk(obj)


# ---------------------------------------------------------------------------------------------------------------
# sealing a tool output
# ---------------------------------------------------------------------------------------------------------------
NOTE = ("# Mudra sealed {n} sensitive value(s) as handles like {example}. Use a handle exactly as written in tool "
        "arguments; Mudra puts the real value in where policy allows.")  # fmt: skip


@dataclass
class SealConfig:
    enabled: bool
    kinds: set[str]
    note: bool = True


def _records(obj: Any):
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from _records(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _records(v)


def seal_structure(
    parsed: Any,
    vault: Vault,
    cfg: SealConfig,
    *,
    tool: str,
    resource: str,
    classification: int,
    trusted: bool,
    corporate: set[str],
    extra_scan=None,
) -> tuple[Any, list[Sealed]]:
    """Seal a parsed tool output (dict/list). Returns a sealed deep copy and the handles issued."""
    out = copy.deepcopy(parsed)
    issued: list[Sealed] = []

    def emails_in(rec: dict) -> set[str]:
        found: set[str] = set()
        for v in rec.values():
            if isinstance(v, str):
                found.update(e.lower() for e in EMAIL_RE.findall(v))
        return found

    def do_seal(value: Any, kind: str, field_name: str, rec: dict | None, source: str) -> str:
        rid = None
        if rec is not None and rec.get("id") is not None:
            rid = str(rec.get("id"))
        h = vault.seal(value, kind, tool=tool, resource=resource, classification=classification, trusted=trusted,
                       field=field_name, record_id=rid, subject_emails=frozenset(emails_in(rec) if rec else ()),
                       source=source)  # fmt: skip
        s = vault.by_handle[h]
        if s not in issued:
            issued.append(s)
        return h

    def seal_text(text: str, field_name: str, rec: dict | None) -> str:
        hits = [(k, t, "pattern") for k, t in pattern_hits(text)]
        if extra_scan is not None and len(text.split()) >= 3:
            hits += [(k, t, "parda") for k, t in extra_scan(text)
                     if not any(t == h or t in h or h in t for _, h, _ in hits)]  # fmt: skip
        for kind, raw, source in sorted(hits, key=lambda h: -len(h[1])):
            if kind not in cfg.kinds:
                continue
            if kind == "EMAIL" and _corporate(raw, corporate):
                continue
            if raw in text:
                text = text.replace(raw, do_seal(raw, kind, field_name, rec, source))
        return text

    def visit(node: Any, rec: dict | None, path: str) -> Any:
        if isinstance(node, dict):
            for k, v in list(node.items()):
                kind = key_kind(k)
                fname = f"{path}.{k}" if path else str(k)
                if (kind in cfg.kinds and v is not None and not isinstance(v, bool | dict | list) and str(v).strip()
                        and not HANDLE_RE.fullmatch(str(v))):  # fmt: skip
                    if kind == "EMAIL" and _corporate(str(v), corporate):
                        continue
                    if kind in ("PHONE", "NATIONAL_ID", "CARD") and sum(c.isdigit() for c in str(v)) < 4:
                        continue
                    node[k] = do_seal(v, kind, str(k), node, "key")
                else:
                    node[k] = visit(v, node, fname)
            return node
        if isinstance(node, list):
            return [visit(v, rec, path) for v in node]
        if isinstance(node, str):
            return seal_text(node, path.rsplit(".", 1)[-1] or "(text)", rec)
        return node

    out = visit(out, None, "")
    return out, issued


def seal_text_output(text: str, vault: Vault, cfg: SealConfig, *, tool: str, resource: str, classification: int,
                     trusted: bool, corporate: set[str], extra_scan=None) -> tuple[str, list[Sealed]]:  # fmt: skip
    wrapped, issued = seal_structure({"text": text}, vault, cfg, tool=tool, resource=resource,
                                     classification=classification, trusted=trusted, corporate=corporate,
                                     extra_scan=extra_scan)  # fmt: skip
    return wrapped["text"], issued


def _corporate(addr: str, corporate: set[str]) -> bool:
    d = domain_of(addr) if "@" in addr else ""
    return bool(d) and any(d == c or d.endswith("." + c) for c in corporate)


def note_for(issued: list[Sealed]) -> str:
    return NOTE.format(n=len(issued), example=issued[0].handle if issued else "[BANK_ACCOUNT_1]")
