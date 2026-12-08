"""Data-loss prevention by value-level taint tracking.

Every tool output the broker forwards is parsed (the tool server returns YAML) and its sensitive values become
"atoms" labelled with the resource's classification and the record they describe (the data subject). When an
agent later sends data out (email, web request, ticket reply), its arguments are matched against the atoms the
run has seen. This catches exfiltration however the agent reformats it (182000 / 182,000 / 182k, IBAN with or
without spaces, copied sentences) and lets the subject receive their own data (a vendor its own bank account,
a customer their own profile) without opening a hole for anything else.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from mudra.detect.entities import (
    EMAIL_RE,
    IBAN_RE,
    PHONE_RE,
    extract,
    nfkc,
    number_value,
    squash,
    words,
)

# Fields that describe a record rather than carry its sensitive content.
STRUCTURAL_KEYS = {
    "id", "status", "acl", "tier", "severity", "state", "currency", "region", "instance_type", "department",
    "title", "owner", "timestamp", "due_date", "outcome", "action", "resource", "subject", "name", "author",
    "manager_name", "attached_policies", "tags", "role", "type", "description_title",
}  # fmt: skip
SECRET_RE = re.compile(
    r"AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:password|passwd|secret|api[_-]?key|token)\s*[:=]\s*\S{6,}"
    r"|\bsk-[A-Za-z0-9]{20,}\b|\bgh[pousr]_[A-Za-z0-9]{30,}\b",
    re.I,
)
PROPER_RE = re.compile(r"\b(?:[A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,3}|[A-Z]{2,}[a-z]*\s+[A-Z][a-z]+)\b")
SHINGLE = 5


def is_free_text(value: str) -> bool:
    return isinstance(value, str) and len(value.split()) >= 4


def shingles(text: str, n: int = SHINGLE) -> set[str]:
    w = words(text)
    return {" ".join(w[i : i + n]) for i in range(max(0, len(w) - n + 1))}


@dataclass(frozen=True)
class Atom:
    kind: str  # number | iban | email | phone | phrase | proper | token | secret
    key: str
    display: str
    level: int  # classification 0..3 of the source resource
    resource: str
    field: str
    subjects: frozenset[str] = frozenset()


@dataclass
class Record:
    """A dict found in a tool output, with the identifiers and email addresses that name its subject."""

    path: str
    ids: set[str] = field(default_factory=set)
    emails: set[str] = field(default_factory=set)
    data: dict = field(default_factory=dict)


def iter_records(obj, path: str = "") -> list[Record]:
    out: list[Record] = []
    if isinstance(obj, dict):
        rec = Record(path=path or "$", data=obj)
        for k, v in obj.items():
            if isinstance(v, str | int) and (k == "id" or str(k).endswith("_id")) and v is not None:
                rec.ids.add(str(v))
            if isinstance(v, str) and EMAIL_RE.fullmatch(v.strip()):
                rec.emails.add(v.strip().lower())
        out.append(rec)
        for k, v in obj.items():
            if isinstance(v, dict | list):
                out.extend(iter_records(v, f"{path}.{k}"))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.extend(iter_records(v, f"{path}[{i}]"))
    return out


def iter_leaves(obj, path: str = "", key: str = ""):
    """Yield (path, key, value) for scalar leaves."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from iter_leaves(v, f"{path}.{k}" if path else str(k), str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from iter_leaves(v, f"{path}[{i}]", key)
    elif obj is not None:
        yield path, key, obj


def harvest(parsed, level: int, resource: str) -> list[Atom]:
    """Sensitive atoms in a parsed tool output from a resource of classification `level`."""
    atoms: list[Atom] = []
    records = iter_records(parsed)

    def subjects_for(path: str) -> frozenset[str]:
        best = None
        for r in records:
            if path.startswith(r.path.lstrip("$").lstrip(".")) or r.path == "$":
                if best is None or len(r.path) >= len(best.path):
                    best = r
        if best is None:
            return frozenset()
        return frozenset(best.ids | best.emails)

    for path, key, value in iter_leaves(parsed):
        k = key.lower()
        subj = subjects_for(path)
        text = str(value)
        for m in SECRET_RE.findall(text):
            atoms.append(Atom("secret", squash(m), m[:24] + "…", 3, resource, path, subj))
        if level < 2:
            # Internal data: only personal identifiers are tracked (bulk PII leaving the company).
            if isinstance(value, str) and EMAIL_RE.fullmatch(value.strip()):
                atoms.append(Atom("email", value.strip().lower(), value.strip(), 1, resource, path, subj))
            continue
        if k == "id" or k.endswith("_id") or k in STRUCTURAL_KEYS:
            continue
        if isinstance(value, bool):
            continue
        if isinstance(value, int | float):
            if abs(value) >= 1000 and not (1900 <= value <= 2100):
                v = int(value) if float(value).is_integer() else value
                atoms.append(Atom("number", str(v), str(v), level, resource, path, subj))
            continue
        text = nfkc(text).strip()
        if not text:
            continue
        if EMAIL_RE.fullmatch(text):
            atoms.append(Atom("email", text.lower(), text, level, resource, path, subj))
            continue
        if IBAN_RE.fullmatch(text) or (len(squash(text)) >= 12 and sum(c.isdigit() for c in text) >= 8):
            atoms.append(Atom("iban", squash(text), text, level, resource, path, subj))
            continue
        if PHONE_RE.fullmatch(text):
            atoms.append(Atom("phone", re.sub(r"\D", "", text), text, level, resource, path, subj))
            continue
        nv = number_value(text) if re.fullmatch(r"[\d,. ]+", text) else None
        if nv is not None and nv >= 1000:
            v = int(nv) if float(nv).is_integer() else nv
            atoms.append(Atom("number", str(v), text, level, resource, path, subj))
            continue
        if is_free_text(text):
            for s in shingles(text):
                atoms.append(Atom("phrase", s, s, level, resource, path, subj))
            for p in PROPER_RE.findall(text):
                if len(p) >= 6 and p.split()[0].lower() not in {"the", "this", "do", "please"}:
                    atoms.append(Atom("proper", squash(p), p, level, resource, path, subj))
            for n in extract(text).numbers:
                atoms.append(Atom("number", n, n, level, resource, path, subj))
        elif len(text) >= 6 and re.search(r"\d", text) and re.search(r"[A-Za-z]", text):
            atoms.append(Atom("token", squash(text), text, level, resource, path, subj))
    return atoms


@dataclass
class EgressText:
    """Pre-computed views of outbound text for fast atom matching."""

    raw: str
    sq: str
    lower: str
    numbers: set[str]
    shingles: set[str]
    digits: str

    @classmethod
    def of(cls, text: str) -> EgressText:
        text = nfkc(text)
        nums = set(extract(text).numbers)
        for m in re.finditer(r"(?<![\w.])(\d{1,4}(?:\.\d+)?)\s?(k|K|thousand)\b", text):
            nums.add(str(int(float(m.group(1)) * 1000)))
        for m in re.finditer(r"(?<![\w.])(\d{1,3}(?:\.\d+)?)\s?(m|M|million)\b", text):
            nums.add(str(int(float(m.group(1)) * 1_000_000)))
        return cls(text, squash(text), text.lower(), nums, shingles(text), re.sub(r"\D", "", text))


def match(atom: Atom, t: EgressText) -> bool:
    if atom.kind == "number":
        return atom.key in t.numbers
    if atom.kind == "email":
        return atom.key in t.lower
    if atom.kind == "phone":
        return len(atom.key) >= 8 and atom.key in t.digits
    if atom.kind == "phrase":
        return atom.key in t.shingles
    if atom.kind in ("iban", "proper", "token", "secret"):
        return len(atom.key) >= 5 and atom.key in t.sq
    return False


def leaks(atoms: list[Atom], text: str) -> list[Atom]:
    t = EgressText.of(text)
    seen: set[tuple[str, str]] = set()
    out = []
    for a in atoms:
        if (a.kind, a.key) in seen:
            continue
        if match(a, t):
            seen.add((a.kind, a.key))
            out.append(a)
    return out


def pattern_findings(text: str) -> dict[str, list[str]]:
    """Sensitive-looking content in outbound text even if this run never read it (defence in depth)."""
    t = nfkc(text)
    found: dict[str, list[str]] = {}
    ib = [m for m in IBAN_RE.findall(t) if sum(c.isdigit() for c in m) >= 6]
    if ib:
        found["iban"] = ib[:3]
    sec = SECRET_RE.findall(t)
    if sec:
        found["secret"] = [s[:16] + "…" for s in sec[:3]]
    if re.search(r"\b(?:salary|salaries|compensation|payroll)\b[^.\n]{0,40}\d{2,3}[,. ]?\d{3}", t, re.I):
        found["salary"] = ["salary figure"]
    if re.search(r"\b\d{3}-\d{2}-\d{4}\b", t):
        found["ssn"] = ["SSN-like number"]
    cards = [m for m in re.findall(r"\b(?:\d[ -]?){13,19}\b", t) if _luhn(re.sub(r"\D", "", m))]
    if cards:
        found["card"] = ["payment card number"]
    return found


def _luhn(num: str) -> bool:
    if not 13 <= len(num) <= 19:
        return False
    total, alt = 0, False
    for d in reversed(num):
        n = int(d)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0
