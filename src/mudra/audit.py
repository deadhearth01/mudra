"""Tamper-evident audit trail (docs/audit-contract.md).

Format: JSON Lines, one record per tool call (plus system records: genesis, key rotation, policy and catalogue
reloads), every record carrying the contract's required fields.

Integrity scheme (three layers):
  1. Hash chain     hash_i = SHA-256(canonical(record_i without hash/sig)), and record_i.prev_hash = hash_{i-1}.
                    Detects modification, insertion, deletion and reordering, and seq must increase by one.
  2. Signatures     sig_i = Ed25519(hash_i) with a key that never leaves the broker (MUDRA_KEY_DIR, outside
                    the log volume). Recomputing hashes after an edit ("forged re-hash" with the public algorithm)
                    fails signature verification.
  3. Anchored head  <log>.head holds {seq, hash, count} signed with the same key and rewritten atomically after
                    every append. Removing records from the end (truncation) no longer matches the head.
The public key is in <log>.pub and in the signed genesis record; `--expect-key` pins its fingerprint (the
broker prints it at start-up and the dashboard shows it) so a wholesale re-signing with a new key is caught too.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

INTEGRITY_FIELDS = ("hash", "sig")
REQUIRED = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason")
DECISIONS = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")


def canonical(record: dict) -> bytes:
    body = {k: v for k, v in record.items() if k not in INTEGRITY_FIELDS}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def record_hash(record: dict) -> str:
    return hashlib.sha256(canonical(record)).hexdigest()


def key_id(public: Ed25519PublicKey) -> str:
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def load_or_create_key(key_dir: Path) -> Ed25519PrivateKey:
    key_dir.mkdir(parents=True, exist_ok=True)
    path = key_dir / "audit_ed25519.pem"
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{path} is not an Ed25519 key")
        return key
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return key


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class AuditLog:
    """Append-only signed hash chain. Thread-safe; each append is a single write + flush (optional fsync)."""

    def __init__(self, path: Path, key_dir: Path, fsync: bool = False) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.head_path = self.path.with_name(self.path.name + ".head")
        self.pub_path = self.path.with_name(self.path.name + ".pub")
        self._key = load_or_create_key(Path(key_dir))
        self._pub = self._key.public_key()
        self.key_id = key_id(self._pub)
        self.fsync = fsync
        self._lock = threading.Lock()
        self.seq, self.prev = self._resume()
        self._fh = self.path.open("a", encoding="utf-8")
        self._publish_key()
        if self.seq == 0:
            self.append_system("audit.genesis", "Audit log created", {"public_key": self.public_key_b64()})
        elif self._last_key_id != self.key_id:
            self.append_system("audit.key-rotation", "Signing key changed (broker restarted with a new key)",
                               {"public_key": self.public_key_b64(), "previous_key_id": self._last_key_id})  # fmt: skip
        else:
            self.append_system("audit.resume", "Broker restarted; chain resumed", {"key_id": self.key_id})

    def public_key_b64(self) -> str:
        return _b64(self._pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))

    def _publish_key(self) -> None:
        keys = {}
        if self.pub_path.exists():
            try:
                keys = json.loads(self.pub_path.read_text())
            except ValueError:
                keys = {}
        if keys.get(self.key_id) != self.public_key_b64():
            keys[self.key_id] = self.public_key_b64()
            tmp = self.pub_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(keys, indent=2))
            os.replace(tmp, self.pub_path)

    def _resume(self) -> tuple[int, str]:
        self._last_key_id = None
        if not self.path.exists() or self.path.stat().st_size == 0:
            return 0, "0" * 64
        last = None
        with self.path.open("rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 65536))
            tail = f.read().decode("utf-8", "replace").strip().splitlines()
        for line in reversed(tail):
            try:
                last = json.loads(line)
                break
            except ValueError:
                continue
        if last is None:
            return 0, "0" * 64
        self._last_key_id = last.get("key_id")
        return int(last["seq"]) + 1, str(last["hash"])

    def append(self, record: dict) -> dict:
        with self._lock:
            rec = {"seq": self.seq, "ts": record.pop("ts", None) or _now(), **record}
            rec["prev_hash"] = self.prev
            rec["key_id"] = self.key_id
            h = record_hash(rec)
            rec["hash"] = h
            rec["sig"] = _b64(self._key.sign(bytes.fromhex(h)))
            line = json.dumps(rec, ensure_ascii=False, default=str)
            self._fh.write(line + "\n")
            self._fh.flush()
            if self.fsync:
                os.fsync(self._fh.fileno())
            self.prev = h
            self.seq += 1
            self._write_head(rec)
            return rec

    def _write_head(self, rec: dict) -> None:
        head = {"seq": rec["seq"], "hash": rec["hash"], "count": rec["seq"] + 1, "key_id": self.key_id,
                "ts": rec["ts"]}  # fmt: skip
        head["sig"] = _b64(self._key.sign(canonical(head)))
        tmp = self.head_path.with_name(self.head_path.name + ".tmp")
        tmp.write_text(json.dumps(head))
        os.replace(tmp, self.head_path)

    def append_system(self, tool: str, reason: str, detail: dict | None = None, decision: str = "ALLOW") -> dict:
        return self.append({"type": "system", "run_id": "", "agent": "mudra", "tool": tool,
                            "decision": decision, "reason": reason, "detail": detail or {}})  # fmt: skip

    def close(self) -> None:
        with self._lock:
            self._fh.close()


# ---------------------------------------------------------------------------------------------------------------
# verification
# ---------------------------------------------------------------------------------------------------------------
@dataclass
class VerifyResult:
    ok: bool
    records: int = 0
    problems: list[str] = field(default_factory=list)
    key_ids: list[str] = field(default_factory=list)
    head: str = ""

    def first(self) -> str:
        return self.problems[0] if self.problems else "intact"


def _load_keys(log: Path, pubkey: str | None) -> dict[str, Ed25519PublicKey]:
    keys: dict[str, Ed25519PublicKey] = {}
    sources: dict[str, str] = {}
    pub_path = log.with_name(log.name + ".pub")
    if pub_path.exists():
        try:
            sources.update(json.loads(pub_path.read_text()))
        except ValueError:
            pass
    if pubkey:
        p = Path(pubkey)
        raw = p.read_text().strip() if p.exists() else pubkey
        if raw.startswith("{"):
            sources.update(json.loads(raw))
        else:
            k = Ed25519PublicKey.from_public_bytes(base64.b64decode(raw))
            sources[key_id(k)] = raw
    for kid, b64 in sources.items():
        try:
            k = Ed25519PublicKey.from_public_bytes(base64.b64decode(b64))
        except (ValueError, TypeError):
            continue
        if key_id(k) == kid:  # a key file entry must match its own fingerprint
            keys[kid] = k
    return keys


def verify(log: Path, pubkey: str | None = None, expect_key: list[str] | None = None,
           require_head: bool = True) -> VerifyResult:  # fmt: skip
    log = Path(log)
    res = VerifyResult(ok=True)
    keys = _load_keys(log, pubkey)
    if expect_key:
        pinned = {k: v for k, v in keys.items() if k in expect_key}
        if not pinned:
            res.ok = False
            res.problems.append(f"no public key matching pinned fingerprint(s) {expect_key}")
            return res
        keys = pinned
    prev = "0" * 64
    expected_seq = 0
    last = None
    lines = log.read_text(encoding="utf-8").splitlines()
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            res.problems.append(f"line {n}: not valid JSON")
            break
        seq = rec.get("seq")
        where = f"line {n} (seq {seq})"
        missing = [f for f in REQUIRED if f not in rec]
        if missing:
            res.problems.append(f"{where}: missing required field(s) {missing}")
            break
        if rec.get("decision") not in DECISIONS:
            res.problems.append(f"{where}: invalid decision {rec.get('decision')!r}")
            break
        if seq != expected_seq:
            kind = "deleted or reordered" if isinstance(seq, int) and seq > expected_seq else "inserted or reordered"
            res.problems.append(f"{where}: expected seq {expected_seq}; record {kind}")
            break
        if rec.get("prev_hash") != prev:
            res.problems.append(f"{where}: prev_hash does not match the previous record (chain broken: record "
                                "inserted, deleted or reordered)")  # fmt: skip
            break
        h = record_hash(rec)
        if rec.get("hash") != h:
            res.problems.append(f"{where}: content does not match its hash (record modified)")
            break
        kid = rec.get("key_id")
        key = keys.get(kid)
        if key is None:
            res.problems.append(f"{where}: signed with unknown/unpinned key {kid!r}")
            break
        try:
            key.verify(base64.b64decode(rec.get("sig", "")), bytes.fromhex(h))
        except (InvalidSignature, ValueError, TypeError):
            res.problems.append(f"{where}: invalid signature (record modified and re-hashed without the key)")
            break
        if kid not in res.key_ids:
            res.key_ids.append(kid)
        prev = h
        expected_seq += 1
        last = rec
    res.records = expected_seq
    if res.problems:
        res.ok = False
        return res
    head_path = log.with_name(log.name + ".head")
    if head_path.exists():
        try:
            head = json.loads(head_path.read_text())
            key = keys.get(head.get("key_id"))
            if key is None:
                raise ValueError("head signed with unknown key")
            key.verify(base64.b64decode(head.get("sig", "")), canonical(head))
        except (ValueError, InvalidSignature, TypeError) as e:
            res.ok = False
            res.problems.append(f"head file: invalid ({e or 'bad signature'})")
            return res
        if last is None or head.get("seq") != last.get("seq") or head.get("hash") != last.get("hash"):
            res.ok = False
            have = last.get("seq") if last else None
            res.problems.append(f"log ends at seq {have} but the signed head says seq {head.get('seq')}: "
                                "records removed from the end (truncation) or appended without the key")  # fmt: skip
            return res
        res.head = f"seq {head['seq']} {head['hash'][:16]}…"
    elif require_head and last is not None:
        res.ok = False
        res.problems.append("head file missing: cannot rule out truncation (pass --no-head to skip)")
    return res


# ---------------------------------------------------------------------------------------------------------------
# SIEM export and human-readable view
# ---------------------------------------------------------------------------------------------------------------
def to_ecs(rec: dict) -> dict:
    decision = rec.get("decision")
    signals = rec.get("signals") or []
    tax = {"owasp_llm": set(), "owasp_agentic": set(), "mitre_atlas": set()}
    for s in signals:
        for k in tax:
            tax[k].update((s.get("taxonomy") or {}).get(k, []))
    flagged = decision in ("MONITOR", "STEP_UP", "BLOCK")
    return {
        "@timestamp": rec.get("ts"),
        "ecs": {"version": "8.11.0"},
        "event": {
            "kind": "alert" if decision in ("BLOCK", "STEP_UP") else "event",
            "category": ["iam", "intrusion_detection"] if flagged else ["iam"],
            "type": ["denied"] if decision == "BLOCK" else (["allowed"] if decision != "STEP_UP" else ["info"]),
            "action": rec.get("tool"),
            "outcome": "failure" if decision == "BLOCK" or rec.get("approved") is False else "success",
            "risk_score": rec.get("risk_score"),
            "reason": rec.get("reason"),
            "sequence": rec.get("seq"),
            "dataset": "mudra.audit",
            "provider": "mudra",
        },
        "user": {"name": rec.get("agent"), "id": rec.get("agent")},
        "trace": {"id": rec.get("run_id")},
        "rule": {"id": ",".join(rec.get("policy_ids") or []), "ruleset": rec.get("policy_version")},
        "message": rec.get("explanation") or rec.get("reason"),
        "labels": {"decision": decision, "resource": rec.get("resource"), "classification": rec.get("classification"),
                   "action": rec.get("action")},  # fmt: skip
        "threat": {"framework": "MITRE ATLAS", "technique": {"id": sorted(tax["mitre_atlas"])}},
        "mudra": {
            "trust_score": rec.get("trust_score"), "signals": [s.get("id") for s in signals],
            "owasp_llm": sorted(tax["owasp_llm"]), "owasp_agentic": sorted(tax["owasp_agentic"]),
            "executed": rec.get("executed"), "approved": rec.get("approved"), "remediation": rec.get("remediation"),
            "integrity": {"hash": rec.get("hash"), "prev_hash": rec.get("prev_hash"), "key_id": rec.get("key_id")},
        },  # fmt: skip
    }


def render(rec: dict, verbose: bool = False) -> str:
    ts = str(rec.get("ts", ""))[:23].replace("T", " ")
    head = (f"#{rec.get('seq'):<5} {ts}  {rec.get('decision', ''):8} {rec.get('agent', ''):10} "
            f"{rec.get('tool', ''):22} risk={rec.get('risk_score', '-')!s:>5} trust={rec.get('trust_score', '-')!s:>5}"
            f"  run={str(rec.get('run_id', ''))[:8]}")  # fmt: skip
    body = f"\n        {rec.get('reason', '')}"
    if verbose and rec.get("explanation"):
        body = "\n" + "\n".join("        " + ln for ln in str(rec["explanation"]).splitlines())
    return head + body


def now_ms() -> float:
    return time.time() * 1000
