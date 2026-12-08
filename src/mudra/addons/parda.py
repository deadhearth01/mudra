"""Optional add-on: parda as a second PII engine (https://github.com/deadhearth01/parda).

parda is a local PII filter (Rust, checksum rules plus an on-device GLiNER model). When its daemon runs next to
Mudra and ``MUDRA_PARDA_SOCKET`` points at its socket (``$PARDA_HOME/run/parda.sock``), Mudra asks it to scan
free text that Mudra's own rules cannot read well: addresses, Indian and global IDs written in prose, phone
numbers in unusual formats. Two uses:

* **inbound**: extra values to seal in tool outputs (names and organisations stay visible on purpose);
* **outbound**: personal data in outgoing free text (email bodies, ticket replies, URLs) that did not come from a
  sealed handle raises a ``parda.pii-egress`` signal.

It is an add-on, so it fails open: if parda is not running or is slow, Mudra's built-in rules still apply and
the call is never delayed by more than the timeout. Protocol: NDJSON over a Unix socket, ``Hello`` then ``Scan``.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import threading
import time
from collections import Counter

log = logging.getLogger("mudra.parda")

# parda kind -> Mudra seal kind. Person / Organization / Url / IP stay visible: the agent needs them.
KIND_MAP = {
    "Iban": "BANK_ACCOUNT", "BankAccount": "BANK_ACCOUNT", "Ifsc": "BANK_ACCOUNT", "Upi": "BANK_ACCOUNT",
    "CreditCard": "CARD",
    "Aadhaar": "NATIONAL_ID", "Pan": "NATIONAL_ID", "Passport": "NATIONAL_ID", "UsSsn": "NATIONAL_ID",
    "UkNino": "NATIONAL_ID", "VoterId": "NATIONAL_ID", "DrivingLicence": "NATIONAL_ID", "Gstin": "NATIONAL_ID",
    "DateOfBirth": "DOB", "Phone": "PHONE", "Email": "EMAIL", "Address": "ADDRESS",
}  # fmt: skip
MIN_SCORE = 0.6


class PardaClient:
    def __init__(self, socket_path: str, timeout_s: float = 0.25) -> None:
        self.path = socket_path
        self.timeout = timeout_s
        self._sock: socket.socket | None = None
        self._buf = b""
        self._lock = threading.Lock()
        self._down_until = 0.0
        self.stats: Counter = Counter()

    # -- transport ---------------------------------------------------------------------------------------------
    def _connect(self) -> socket.socket:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.path)
        self._sock, self._buf = s, b""
        hello = self._exchange({"op": "Hello", "version": 1})
        if hello.get("kind") != "Ok":
            raise ConnectionError(f"parda handshake refused: {hello}")
        return s

    def _exchange(self, req: dict) -> dict:
        assert self._sock is not None
        self._sock.sendall(json.dumps(req).encode() + b"\n")
        while b"\n" not in self._buf:
            chunk = self._sock.recv(65536)
            if not chunk:
                raise ConnectionError("parda closed the connection")
            self._buf += chunk
        line, self._buf = self._buf.split(b"\n", 1)
        return json.loads(line)

    def _close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        self._sock = None

    # -- API ---------------------------------------------------------------------------------------------------
    def available(self) -> bool:
        return os.path.exists(self.path) and time.monotonic() >= self._down_until

    def scan(self, text: str) -> list[dict] | None:
        """parda detections for ``text``, or None when parda is unavailable (fail open)."""
        if not text.strip() or not self.available():
            return None
        t0 = time.perf_counter()
        with self._lock:
            for attempt in (1, 2):
                try:
                    if self._sock is None:
                        self._connect()
                    resp = self._exchange({"op": "Scan", "text": text[:20000]})
                    break
                except (OSError, ValueError, ConnectionError) as e:
                    self._close()
                    if attempt == 2:
                        self.stats["errors"] += 1
                        self._down_until = time.monotonic() + 5.0  # back off; Mudra's own rules carry on
                        log.debug("parda unavailable: %s", e)
                        return None
        self.stats["scans"] += 1
        self.stats["ms_total"] += int((time.perf_counter() - t0) * 1000)
        if resp.get("kind") != "Ok":
            self.stats["errors"] += 1
            return None
        raw = text[:20000].encode()
        dets = []
        for d in resp.get("detections") or []:
            if float(d.get("score", 0)) < MIN_SCORE:
                continue
            span = d.get("span") or d  # the daemon reports UTF-8 byte offsets and never echoes values back
            if d.get("text") is None and "start" in span:
                d["text"] = raw[int(span["start"]) : int(span["end"])].decode("utf-8", "replace")
            dets.append(d)
        self.stats["detections"] += len(dets)
        return dets

    def sealable(self, text: str) -> list[tuple[str, str]]:
        """(Mudra kind, text) pairs parda finds in ``text`` that Mudra may seal."""
        out = []
        for d in self.scan(text) or []:
            kind = KIND_MAP.get(str(d.get("kind")))
            if kind and d.get("text"):
                out.append((kind, str(d["text"])))
        if out:
            self.stats["sealed_hits"] += len(out)
        return out

    def snapshot(self) -> dict:
        s = dict(self.stats)
        s["connected"] = self._sock is not None
        s["socket"] = self.path
        s["avg_ms"] = round(s.get("ms_total", 0) / s["scans"], 2) if s.get("scans") else None
        return s


_client: PardaClient | None = None


def client() -> PardaClient | None:
    """The configured parda client, or None when the add-on is off (MUDRA_PARDA_SOCKET unset)."""
    global _client
    path = os.environ.get("MUDRA_PARDA_SOCKET", "").strip()
    if not path:
        return None
    if _client is None or _client.path != path:
        _client = PardaClient(path, float(os.environ.get("MUDRA_PARDA_TIMEOUT_S", "0.25")))
    return _client
