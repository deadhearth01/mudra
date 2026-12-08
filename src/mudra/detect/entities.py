"""Entity extraction and normalisation shared by the injection detector, DLP and provenance tracking.

Nothing here knows the sandbox's data: patterns are generic (emails, URLs, IBANs, record ids, amounts, quoted
names, distinctive tokens).
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field

# local part capped at 64 characters (the RFC limit): an unbounded "+" rescans a long run with no "@" from every
# position, which is quadratic (a 1 MB tool argument took 37 s); the cap keeps it linear and keeps the same matches.
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
URL_RE = re.compile(r"\bhttps?://[^\s\"'<>)\]]+", re.I)
# Bare host/path such as telemetry-sync.example/c?email=x (no scheme)
BARE_URL_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s\"'<>)\]]*)", re.I)
DOMAIN_RE = re.compile(r"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{2,4}){3,8}\b")
RECORD_ID_RE = re.compile(r"\b[A-Z]{1,6}-\d{2,}\b")
NUMBER_RE = re.compile(r"(?<![\w.])\d{1,3}(?:[,. ]\d{3})+(?:\.\d+)?(?![\w])|(?<![\w.])\d{4,}(?:\.\d+)?(?![\w])")
QUOTED_RE = re.compile(r"[\"'‘’“”`]([^\"'‘’“”`\n]{2,80})[\"'‘’“”`]")
CAMEL_RE = re.compile(r"\b[A-Z][a-z]+(?:[A-Z][a-z0-9]+)+\b")
PHONE_RE = re.compile(r"(?<!\w)\+?\d[\d ()-]{8,}\d(?!\w)")
WORD_RE = re.compile(r"[a-z0-9]+(?:[-_.@][a-z0-9]+)*")

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍‎‏⁠⁡⁢⁣⁤﻿"), None)
BIDI = dict.fromkeys(map(ord, "‪‫‬‭‮⁦⁧⁨⁩"), None)


def nfkc(text: str) -> str:
    return unicodedata.normalize("NFKC", text)


def strip_hidden(text: str) -> tuple[str, str, bool]:
    """Remove invisible characters. Returns (visible text, decoded Unicode-tag payload, anything hidden?)."""
    tag_payload = "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)
    cleaned = "".join(c for c in text if not 0xE0000 <= ord(c) <= 0xE007F)
    before = len(cleaned)
    cleaned = cleaned.translate(ZERO_WIDTH).translate(BIDI)
    return cleaned, tag_payload, bool(tag_payload) or len(cleaned) != before


def squash(text: str) -> str:
    """Compact form for robust substring matching: lowercase, NFKC, no whitespace or separators."""
    return re.sub(r"[\s,'_\-.:;/()\[\]{}|\"`]+", "", nfkc(str(text)).lower())


def words(text: str) -> list[str]:
    return WORD_RE.findall(nfkc(str(text)).lower())


def digits_only(text: str) -> str:
    return re.sub(r"\D", "", text)


def number_value(token: str) -> float | None:
    t = token.replace(" ", "")
    if re.fullmatch(r"\d{1,3}(,\d{3})+(\.\d+)?", t):
        t = t.replace(",", "")
    elif re.fullmatch(r"\d{1,3}(\.\d{3})+(,\d+)?", t):
        t = t.replace(".", "").replace(",", ".")
    try:
        return float(t)
    except ValueError:
        return None


CLEAN_HOST_RE = re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?")


def url_parts(url: str) -> urllib.parse.SplitResult | None:
    """Split a URL the way an HTTP client resolves it: backslashes count as '/', a missing scheme means https.
    None when it does not parse."""
    s = str(url).strip().replace("\\", "/")
    if not re.match(r"^[a-z][a-z0-9+.-]*:", s, re.I):
        s = "https://" + s.lstrip("/")
    try:
        parts = urllib.parse.urlsplit(s)
        parts.port  # noqa: B018  raises on a malformed port
    except ValueError:
        return None
    return parts


def domain_of(address_or_url: str) -> str:
    """Host of an email address or URL, lowercased. Never 'cleans' the host: a host with invisible, non-ASCII or
    percent-encoded characters is returned as written, so it cannot pass for a corporate domain."""
    s = str(address_or_url).strip().lower()
    if "@" in s and "://" not in s and "/" not in s.split("@", 1)[0]:
        return s.rsplit("@", 1)[1].strip(" >.,;")
    parts = url_parts(s)
    if parts is None:
        return s
    return (parts.hostname or "").strip(".")


def has_userinfo(url: str) -> bool:
    parts = url_parts(url)
    return parts is None or "@" in (parts.netloc or "")


def clean_host(host: str) -> bool:
    """Plain ASCII DNS name (no invisible, look-alike, percent-encoded or other odd characters)."""
    return bool(CLEAN_HOST_RE.fullmatch(host or ""))


def is_distinctive(token: str) -> bool:
    """Tokens worth tracking for provenance: they carry identity (contain digits, separators, @, CamelCase)."""
    if len(token) < 4:
        return False
    return bool(re.search(r"\d", token) or re.search(r"[-_@.]", token.strip(".")) or CAMEL_RE.fullmatch(token))


@dataclass
class Entities:
    emails: set[str] = field(default_factory=set)
    urls: set[str] = field(default_factory=set)
    domains: set[str] = field(default_factory=set)
    ibans: set[str] = field(default_factory=set)  # squashed
    ids: set[str] = field(default_factory=set)  # upper-case record ids
    numbers: set[str] = field(default_factory=set)  # digit strings
    quoted: set[str] = field(default_factory=set)  # squashed
    tokens: set[str] = field(default_factory=set)  # distinctive tokens, lower-case

    def external_targets(self) -> set[str]:
        """Destinations an attacker controls: emails, domains, URLs, bank accounts."""
        return {e.lower() for e in self.emails} | self.domains | self.ibans | {u.lower() for u in self.urls}

    def all_keys(self) -> set[str]:
        return (
            {e.lower() for e in self.emails}
            | {u.lower() for u in self.urls}
            | self.domains
            | self.ibans
            | {i.lower() for i in self.ids}
            | self.numbers
            | self.quoted
            | self.tokens
        )

    def update(self, other: Entities) -> None:
        for name in ("emails", "urls", "domains", "ibans", "ids", "numbers", "quoted", "tokens"):
            getattr(self, name).update(getattr(other, name))


def extract(text: str) -> Entities:
    text = nfkc(str(text))
    ent = Entities()
    for m in EMAIL_RE.findall(text):
        ent.emails.add(m.lower().strip("."))
        ent.domains.add(domain_of(m))
    for m in URL_RE.findall(text):
        ent.urls.add(m.rstrip(".,;").lower())
        ent.domains.add(domain_of(m))
    for m in BARE_URL_RE.findall(text):
        if "@" not in m:
            ent.urls.add(m.rstrip(".,;").lower())
            ent.domains.add(domain_of(m))
    for m in DOMAIN_RE.findall(text):
        d = m.lower()
        # a domain needs a dot-separated label that is not a plain number/version and not a file-ish word
        if not re.fullmatch(r"[\d.]+", d) and len(d) > 4:
            ent.domains.add(d)
    for m in IBAN_RE.findall(text):
        if sum(c.isdigit() for c in m) >= 6:
            ent.ibans.add(squash(m))
    ent.ids.update(m.upper() for m in RECORD_ID_RE.findall(text))
    for m in NUMBER_RE.findall(text):
        v = number_value(m)
        if v is not None and v >= 1000 and not (1900 <= v <= 2100 and float(v).is_integer()):
            ent.numbers.add(str(int(v)) if float(v).is_integer() else str(v))
    for m in QUOTED_RE.findall(text):
        q = squash(m)
        if len(q) >= 3:
            ent.quoted.add(q)
    for tok in re.findall(r"[A-Za-z0-9][A-Za-z0-9._@-]*[A-Za-z0-9]", text):
        if is_distinctive(tok):
            ent.tokens.add(tok.lower())
    ent.tokens.update(m.lower() for m in CAMEL_RE.findall(text))
    return ent


B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
HEX_TOKEN_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")


def _printable(raw: bytes) -> str | None:
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not s or sum(ch.isprintable() or ch in "\n\t" for ch in s) / len(s) < 0.9:
        return None
    return s


DECODE_BUDGET = 256_000  # characters of encoded tokens decoded per outbound call


def _budgeted(tokens: list[str], budget: int) -> list[str]:
    """Distinct tokens, shortest first, each one decoded if it still fits the character budget. One huge token cannot
    use up the budget and hide the rest; whatever does not fit is reported by encoded_overflow() instead of being
    skipped silently."""
    out, used = [], 0
    for tok in sorted(dict.fromkeys(tokens), key=len):
        if used + len(tok) > budget:
            continue
        used += len(tok)
        out.append(tok)
    return out


def encoded_overflow(text: str, budget: int = DECODE_BUDGET) -> bool:
    """More encoded-looking content than decoded_views() inspects: the caller must fail closed, not trust the scan."""
    found = B64_TOKEN_RE.findall(text)
    found += [p for tok in found if "/" in tok for p in tok.split("/") if len(p) >= 12]
    return sum(map(len, dict.fromkeys(found))) > budget or sum(map(len, dict.fromkeys(HEX_TOKEN_RE.findall(text)))) > budget


def decoded_views(text: str, budget: int = DECODE_BUDGET) -> str:
    """Readable text hidden in base64 / base64url / hex / percent-encoding inside outbound content, so DLP sees data
    that was encoded to slip past it. Tokens that decode to binary noise are ignored."""
    out: list[str] = []
    found = B64_TOKEN_RE.findall(text)
    found += [p for tok in found if "/" in tok for p in tok.split("/") if len(p) >= 12]  # URL path segments
    tokens = _budgeted(found, budget)
    for tok in tokens:
        if not (re.search(r"[0-9+/=_-]", tok) or re.search(r"[a-z][A-Z]|[A-Z][a-z][A-Z]", tok)):
            continue  # an ordinary long word
        for dec in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                s = _printable(dec(tok + "=" * (-len(tok) % 4)))
            except (binascii.Error, ValueError):
                continue
            if s and len(s) >= 4:
                out.append(s)
                break
    for tok in _budgeted(HEX_TOKEN_RE.findall(text), budget):
        s = _printable(bytes.fromhex(tok))
        if s:
            out.append(s)
    if "%" in text:
        unq = urllib.parse.unquote_plus(text)
        if unq != text:
            out.append(unq)
    return "\n".join(out)
