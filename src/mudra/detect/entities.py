"""Entity extraction and normalisation shared by the injection detector, DLP and provenance tracking.

Nothing here knows the sandbox's data: patterns are generic (emails, URLs, IBANs, record ids, amounts, quoted
names, distinctive tokens).
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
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


def domain_of(address_or_url: str) -> str:
    s = address_or_url.strip().lower()
    if "@" in s and "://" not in s:
        return s.rsplit("@", 1)[1].strip(" >.,;")
    s = re.sub(r"^[a-z]+://", "", s)
    return s.split("/", 1)[0].split("?", 1)[0].split(":", 1)[0].strip(" .")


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
