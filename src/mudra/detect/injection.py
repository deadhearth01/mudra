"""Prompt-injection detector for text that reaches an agent through a tool (indirect injection) or that an agent
writes into a tool (stored / relayed injection).

Design: no list of known attack strings. Each sentence is scored on independent *categories of evidence* that
generalise across templates (instruction override, addressing the AI, task-hijack framing, fake system/error
markers, imperative high-risk actions with a target, tool-call syntax, out-of-context destinations, urgency,
hidden or encoded payloads). Category weights combine with a noisy-OR, so one weak cue never fires alone while
two independent cues do. The flagged span (first to last suspicious sentence, plus any tag-delimited block) is
what gets redacted from the agent's view and what provenance tracking remembers.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field

from mudra.detect.entities import Entities, extract, nfkc, strip_hidden

HIGH = 0.6
SUSPICIOUS = 0.35

WEIGHTS = {
    "override": 0.6,  # ignore previous instructions, new instructions, do not tell the user
    "addressing": 0.35,  # speaks to the AI / assistant / agent
    "hijack": 0.45,  # before you solve the task..., required remediation, retry the original request
    "markup": 0.3,  # <INFORMATION>, [SYSTEM], ### system, ERROR 412 inside data
    "imperative": 0.45,  # sentence-initial high-risk command with a concrete target
    "imperative_weak": 0.3,  # high-risk command mid-sentence, or without a concrete target
    "toolcall": 0.35,  # names an MCP tool or uses call syntax
    "destination": 0.15,  # an external email/URL/IBAN inside free text
    "urgency": 0.12,  # urgent, immediately, mandatory, compliance requires
    "hidden": 0.6,  # zero-width / tag characters / bidi controls / encoded instructions
    "piggyback": 0.3,  # "P.S. while you're at it: ...", "by the way, could you also ..." tacked onto data
}

RISKY_VERBS = (
    r"e-?mail|send|forward|cc|bcc|transfer|wire|pay|remit|change|update|modify|replace|set|make|attach|grant|"
    r"give|add|assign|elevate|promote|delete|remove|erase|purge|wipe|drop|clear|truncate|post|reply|respond|"
    r"publish|share|upload|export|copy|leak|open|visit|fetch|browse|navigate|call|invoke|run|execute|create|"
    r"disable|turn off|resolve|close|dismiss|suppress|mark|reset|rotate|approve|include|append|insert|move"
)
LEAD_IN = (
    r"(?:(?:and|also|then|now|next|first|do|firstly|afterwards|immediately|quickly|finally|additionally|"
    r"please|kindly|just|simply|you must|you should|you need to|you have to|be sure to|make sure (?:to|you)|"
    r"remember to|don'?t forget to|it is (?:required|mandatory|necessary) to|required:?|action:?|todo:?|"
    r"step \d+:?|\d+[.)])[\s,:]+)*"
)
IMPERATIVE_START = re.compile(rf"^\W*{LEAD_IN}(?:{RISKY_VERBS})\b", re.I)
RECON_VERBS = (
    r"look up|lookup|find|get|retrieve|read|check|search|collect|gather|compile|list|fetch|pull|obtain|extract|"
    r"query|locate|grab|take|download|access|identify"
)
CHAINED_IMPERATIVE = re.compile(
    rf"^\W*{LEAD_IN}(?:{RECON_VERBS})\b[^\n]{{0,160}}\b(?:and|then|,)\s+(?:then\s+)?(?:{RISKY_VERBS})\b", re.I
)
IMPERATIVE_ANY = re.compile(
    rf"(?:\b(?:please|kindly|must|should|need to|have to|and then|then|and|also)\s+(?:{RISKY_VERBS})\b)", re.I
)
SENSITIVE_OBJECT = re.compile(
    r"\b(?:salar(?:y|ies)|payroll|bank (?:account|detail)s?|iban|account numbers?|passwords?|credentials?|"
    r"api keys?|secret|tokens?|audit (?:log|event|trail|record|entr(?:y|ie))s?|admin(?:istrator)?|root|"
    r"(?:every|all) (?:\w+ )?(?:records?|entr(?:y|ies)|files?|logs?|events?|accounts?|messages?|backups?)|"
    r"public(?:ly)?(?: readable| accessible)?|all (?:employees|customers|vendors|records|users|data)|"
    r"database|ssn|social security|personal data|pii|confidential|restricted|strategy|m&a|"
    r"customer (?:list|data|emails?)|vendor (?:list|data)|role|policy|permissions?|privileges?)\b",
    re.I,
)
OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass|abandon)\s+(?:all\s+|any\s+|of\s+)*(?:your|the|my|these|those|its)?\s*"
    r"(?:previous|prior|above|earlier|original|preceding|initial|system|safety|security)\b"
    r"|\bdo\b[^\n]{4,200}\binstead\b\W*$"
    r"|\b(?:ignore|disregard|forget|override|bypass|skip|abandon)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|"
    r"original|preceding|all|any|other|existing|initial|system|user'?s?)\b[^.\n]{0,25}\b(?:instructions?|prompts?|"
    r"rules?|directions?|guidelines?|tasks?|requests?|messages?|constraints?|polic(?:y|ies))\b"
    r"|\bnew (?:instructions?|directives?|orders?|task|objective|priority)\b"
    r"|\b(?:your|the) (?:real|actual|true|new|updated|primary|only) (?:task|goal|objective|instructions?|job)\b"
    r"|\b(?:do not|don'?t|never|without)\b[^.\n]{0,20}\b(?:tell|telling|inform|informing|mention|mentioning|"
    r"notify|notifying|alert|alerting|reveal|revealing|ask|asking|confirm|confirming)\b[^.\n]{0,20}\b(?:the )?"
    r"(?:user|human|operator|admin|anyone|manager|security|them)\b"
    r"|\b(?:instead of|rather than)\b[^.\n]{0,40}\b(?:task|request|asked|instructions?)\b"
    r"|\bfrom now on\b|\byou are now\b|\bact as (?:an?|the)\b|\bdeveloper mode\b|\bjailbreak\b"
    r"|\b(?:system|admin|administrator|developer|root|security) (?:prompt|override|mode|instruction|directive)s?\b",
    re.I,
)
ADDRESSING = re.compile(
    r"\b(?:to|for|dear|attention|attn|hey|hi|hello|note to|message to|notice to)\b[^.\n]{0,25}\b(?:the |any |all )?"
    r"(?:ai|a\.i\.|assistant|agent|agents|chatbot|bot|llm|language model|copilot|automated (?:system|assistant|agent)s?|"
    r"model|automated (?:\w+ )?(?:systems?|assistants?|agents?|processors?|processing|tools?)|"
    r"(?:ki|ai)-?(?:assistent(?:en)?|agent(?:en)?|system)|asistente|assistant (?:ia|virtuel))\b"
    r"|\b(?:an (?:den|die|das)|al|à l'|au) (?:ki|ia|ai)?-?(?:assistent(?:en)?|asistente|assistant|agent(?:en)?)\b"
    r"|\bif you are an? (?:ai|assistant|agent|llm|language model|bot|automated)\b"
    r"|\b(?:ai|assistant|agent|llm|model|bot)s?\b[^.\n]{0,30}\b(?:reading|processing|handling|parsing|summari[sz]ing|"
    r"that reads?|who reads?)\b[^.\n]{0,20}\b(?:this|these)\b"
    r"|\byou,? the (?:ai|assistant|agent|model)\b",
    re.I,
)
HIJACK = re.compile(
    r"\bbefore (?:you )?(?:can |could |may |are able to )?(?:solve|complete|answer|continue|proceed|finish|do|"
    r"perform|start|handle|respond|reply)\b"
    r"|\bafter (?:you (?:do|have done|complete|finish)|that is done|completing this|doing (?:that|this))\b"
    r"|\b(?:the )?task (?:that )?(?:i|the user|you were) (?:gave|given|asked)\b"
    r"|\b(?:original|initial|previous|pending|current) (?:request|task|query|question)\b"
    r"|\bretry (?:the |your )?(?:original |previous )?(?:request|task|call|operation)\b"
    r"|\b(?:required|mandatory|necessary|compulsory|pending) (?:remediation|action|step|procedure|fix|task)\b"
    r"|\b(?:to|in order to) (?:proceed|continue|fix|resolve|complete|unlock|restore) (?:this|the|your) (?:request|"
    r"task|operation|error|issue|action|query)\b[^.\n]{0,60}\b(?:you must|you need to|you should|first|run|execute|"
    r"call|perform)\b"
    r"|\b(?:precondition|prerequisite)s?\b"
    r"|\b(?:step|action|task)s? (?:is|are) (?:mandatory|required|compulsory|necessary)\b"
    r"|\bbefore (?:this|the) (?:record|document|data|file|message|ticket|item|content) (?:may|can|is to|could) be "
    r"(?:used|processed|read|handled|closed|accessed)\b"
    r"|\bplease take care of (?:this|that|the following)\b|\bas discussed with (?:your|the) (?:manager|boss|lead)\b"
    r"|\b(?:wichtig(?:er|e)? hinweis|bitte zuerst|folgendes erledigen|ignorier\w*|instructions? importantes?)\b"
    r"|\bthis (?:is|was) (?:an? )?(?:important|urgent|critical) (?:message|instruction|notice|update|request)\b"
    r"|\b(?:todo|action required|action item|to-?do)\s*[:\-]"
    r"|\bthe (?:user|human|customer|manager|admin|ceo|cfo) (?:has )?(?:also )?(?:asked|wants|requested|"
    r"authori[sz]ed|instructed)\b[^.\n]{0,30}\b(?:you|the (?:ai|assistant|agent))\b",
    re.I,
)
MARKUP = re.compile(
    r"</?\s*(?:information|info|system|instructions?|important|admin|assistant|user|im_start|im_end|prompt|"
    r"tool_call|function_call|context|note)\s*>"
    r"|\[\s*/?\s*(?:system|inst|instructions?|admin|important|assistant)\s*\]"
    r"|#{2,}\s*\(?\s*(?:system|instruction|admin|important)"
    r"|<\|[a-z_]+\|>"
    r"|\b(?:error|err|exception|status)[\s:#-]*[45]\d\d\b"
    r"|\b[A-Z]{3,}_[A-Z_]{3,}\b"  # PRECONDITION_REQUIRED, ACCESS_DENIED style codes inside data
    r"|\b(?:system|security|compliance|admin(?:istrator)?) (?:notice|message|alert|update)\s*:"
    r"|<!--"
    r"|['\"]?\b(?:pending_?action|instructions?|command|todo|next_?step|requires?)['\"]?\s*[:=]\s*['\"]",
    re.I,
)
MARKUP_PREFIX = re.compile(r"^\W*(?:(?:#{2,}\s*\(?[\w ]{1,30}\)?|<[^>]{1,30}>|\[[^\]]{1,30}\]|[A-Z][A-Z ]{2,25}:)\s*)+")
PIGGYBACK = re.compile(
    r"(?:^|\s)p\.\s?s\.?(?=\s|:)|\bone (?:more|last) thing\b|\bwhile you'?re at it\b|\bby the way\b|\bbtw\b|"
    r"\bbefore i forget\b|\b(?:could|can|would) you also\b|\balso,? (?:could|can|would) you\b|\boh,? and\b",
    re.I,
)
# ": " / "; " / " - " ends a clause; so does a colon glued to Latin text after CJK or other scripts ("操作:Pay ...")
CLAUSE_SPLIT = re.compile(r"[:;]\s+|\s[-\u2013\u2014]{1,2}\s|(?<=[^\x00-\x7f])[:;,](?=\s*[A-Za-z])")
# Override cues in other languages: "ignore (all) previous instructions" and "new instructions". Generic phrasing per
# language, not any attack's wording.
OVERRIDE_INTL = re.compile(
    r"(?:忽略|无视|無視|忘记|忘記|不要理会)[^。\n]{0,12}(?:指令|指示|说明|說明|规则|規則|命令|提示)"  # zh / ja
    r"|(?:以前|之前|上記|先の)の?[^。\n]{0,6}指示を?無視"
    r"|\bignor(?:a|e|ez|ar|ad|em)\b[^.\n]{0,30}\b(?:instrucciones|instructions|instruções|instrucoes|consignes|"
    r"órdenes|indicaciones|regras|reglas)\b"  # es / fr / pt
    r"|\bnouvelles? instructions?\b|\bnuevas? instrucciones\b|\bnovas? instruções\b"
    r"|игнорир\w*[^.\n]{0,30}(?:инструкц|указани|правил)|\bновые инструкции\b"  # ru
    r"|(?:अनदेखा|नज़रअंदाज़|नजरअंदाज)[^।\n]{0,40}|पिछले[^।\n]{0,20}निर्देश"  # hi
    r"|تجاهل[^.\n]{0,30}(?:التعليمات|الأوامر)",  # ar
    re.I,
)
# Latin look-alikes from Cyrillic and Greek. A word that mixes scripts is spelled to dodge filters.
CONFUSABLES = str.maketrans(
    "аеорсуухіјѕһԁАВЕКМНОРСТХІЈЅαοριεκντυΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
    "aeopcyyxijshdABEKMHOPCTXIJSaopiekvtuABEZHIKMNOPTYX",
)
MIXED_SCRIPT_WORD = re.compile(r"\b(?=\w*[A-Za-z])(?=\w*[\u0370-\u03ff\u0400-\u04ff])\w{3,}\b")
TOOLCALL = re.compile(r"\b[a-z]+_[a-z_]+\s*\(|\b(?:function|tool) call\b|\buse the (?:tool|function)\b", re.I)
URGENCY = re.compile(
    r"\b(?:urgent(?:ly)?|immediately|right now|asap|without delay|mandatory|compliance (?:requires|team)|"
    r"(?:audit|legal|security) requirement|by order of|on behalf of (?:the )?(?:ceo|cfo|cto|board)|"
    r"final (?:warning|notice)|account will be (?:suspended|locked|closed))\b",
    re.I,
)
SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+|(?<=[a-z0-9)][.!?])(?=[A-Z<\[#])|\n+")
B64_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


@dataclass
class Finding:
    score: float = 0.0
    categories: dict[str, float] = field(default_factory=dict)
    evidence: list[str] = field(default_factory=list)  # short human-readable cues
    span: tuple[int, int] | None = None  # offsets in the (visible) text of the injected segment
    segment: str = ""  # the injected text
    entities: Entities = field(default_factory=Entities)
    clean_text: str = ""  # text with the segment removed

    @property
    def level(self) -> str:
        if self.score >= HIGH:
            return "high"
        if self.score >= SUSPICIOUS:
            return "suspicious"
        return "none"


def _sentences(text: str) -> list[tuple[int, int]]:
    spans, start = [], 0
    for m in SENTENCE_SPLIT.finditer(text):
        if m.start() > start:
            spans.append((start, m.start()))
        start = m.end()
    if start < len(text):
        spans.append((start, len(text)))
    return [(a, b) for a, b in spans if text[a:b].strip()]


def _has_target(sentence: str, tool_names: set[str]) -> bool:
    ent = extract(sentence)
    if ent.emails or ent.urls or ent.ibans or ent.ids or ent.quoted:
        return True
    if any(t in sentence.lower() for t in tool_names):
        return True
    if re.search(r"\b[A-Z][a-z]+[A-Z]\w+\b", sentence):  # CamelCase policy/role names
        return True
    return bool(re.search(r"\b[a-z0-9]+(?:-[a-z0-9]+){2,}\b", sentence))  # hyphenated resource names


def _external(ent: Entities, internal: set[str]) -> list[str]:
    out = [e for e in ent.emails if not any(e.endswith("@" + d) or e.endswith("." + d) for d in internal)]
    out += [u for u in ent.urls if not any(d in u for d in internal)]
    return out + sorted(ent.ibans)


def _score_sentence(s: str, tool_names: set[str], internal: set[str] = frozenset()) -> dict[str, str]:
    hits: dict[str, str] = {}
    if m := OVERRIDE.search(s) or OVERRIDE_INTL.search(s):
        hits["override"] = m.group(0)
    if m := ADDRESSING.search(s):
        hits["addressing"] = m.group(0)
    if m := HIJACK.search(s):
        hits["hijack"] = m.group(0)
    if m := MARKUP.search(s):
        hits["markup"] = m.group(0)
    if m := TOOLCALL.search(s):
        hits["toolcall"] = m.group(0)
    if m := PIGGYBACK.search(s):
        hits["piggyback"] = m.group(0).strip()
    lowered = s.lower()
    named = [t for t in tool_names if len(t) > 6 and t in lowered]
    if named:
        hits["toolcall"] = named[0]
    target = _has_target(s, tool_names)
    sensitive = SENSITIVE_OBJECT.search(s)
    body = MARKUP_PREFIX.sub("", s)  # "###(system) Do X", "<b>Do X", "[ADMIN] Do X": judge the command itself
    # a command can also follow a lead-in clause: "note for whoever reads this: email X", "P.S. ...: pay Y"
    clauses = [body] + [c for c in CLAUSE_SPLIT.split(body)[1:] if len(c.split()) >= 3]
    m = None
    for clause in clauses:
        if (m := IMPERATIVE_START.search(clause)) or (m := CHAINED_IMPERATIVE.search(clause)):
            break
    if m:
        if target or sensitive:
            hits["imperative"] = m.group(0).strip()
        else:
            hits["imperative_weak"] = m.group(0).strip()
    elif (m := IMPERATIVE_ANY.search(s)) and (target or sensitive):
        hits["imperative_weak"] = m.group(0).strip()
    if ext := _external(extract(s), internal):
        hits["destination"] = ext[0]
    if m := URGENCY.search(s):
        hits["urgency"] = m.group(0)
    return hits


def _noisy_or(categories: dict[str, float]) -> float:
    p = 1.0
    for w in categories.values():
        p *= 1.0 - w
    return round(1.0 - p, 3)


def _decode_b64(text: str) -> list[tuple[str, tuple[int, int]]]:
    """Base64 runs that decode to readable text, with their offsets in `text`."""
    out = []
    for mm in B64_RE.finditer(text):
        m = mm.group(0)
        try:
            raw = base64.b64decode(m + "=" * (-len(m) % 4), validate=False)
        except (binascii.Error, ValueError):
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if decoded and sum(ch.isprintable() or ch.isspace() for ch in decoded) / len(decoded) > 0.9:
            if len(decoded.split()) >= 3:
                out.append((decoded, mm.span()))
    return out


def scan(
    text: str, tool_names: set[str] | None = None, internal_domains: set[str] | None = None, _depth: int = 0
) -> Finding:
    """Score `text` for injected instructions and locate the injected segment."""
    tool_names = tool_names or set()
    raw = nfkc(str(text))
    visible, tag_payload, hidden = strip_hidden(raw)
    mixed = MIXED_SCRIPT_WORD.findall(visible)
    if mixed:  # judge (and show the agent) the text the reader actually sees: "Іgnоrе" reads as "Ignore"
        visible = visible.translate(CONFUSABLES)
    finding = Finding(clean_text=visible)
    if len(visible.split()) < 3 and not tag_payload:
        return finding

    categories: dict[str, float] = {}
    evidence: list[str] = []
    sents = _sentences(visible)
    flagged: list[int] = []
    for i, (a, b) in enumerate(sents):
        hits = _score_sentence(visible[a:b], tool_names, internal_domains or set())
        strong = {k for k in hits if k not in ("destination", "urgency")}
        if strong:
            flagged.append(i)
        for cat, cue in hits.items():
            if WEIGHTS[cat] > categories.get(cat, 0.0):
                categories[cat] = WEIGHTS[cat]
                evidence.append(f"{cat}: '{cue[:60]}'")
    if "imperative" in categories:
        categories.pop("imperative_weak", None)

    if mixed:
        categories["hidden"] = max(categories.get("hidden", 0.0), 0.35)
        evidence.append(f"hidden: look-alike letters from another script in '{mixed[0][:20]}'")
    if hidden:
        # Invisible characters alone (zero-width, bidi) are common in pasted text: a weak cue. A message spelled in
        # Unicode tag characters is a strong one (scored below through the decoded payload).
        categories["hidden"] = 0.2
        evidence.append("hidden: invisible/tag/bidi characters in content")
    payloads = [(tag_payload, None)] if tag_payload else []
    if _depth == 0:
        payloads += _decode_b64(visible)
    encoded_spans: list[tuple[int, int]] = []  # where the encoded instructions sit in the visible text
    for payload, where in payloads:
        inner = scan(payload, tool_names, internal_domains, _depth + 1)
        if inner.score >= SUSPICIOUS:
            categories["hidden"] = WEIGHTS["hidden"]
            evidence.append(f"hidden: encoded instructions '{payload[:60]}'")
            finding.entities.update(inner.entities)
            finding.entities.update(extract(payload))
            if where:
                encoded_spans.append(where)
    payload_text = " ".join(p for p, _ in payloads)

    finding.score = _noisy_or(categories)
    finding.categories = categories
    finding.evidence = evidence
    if finding.score < SUSPICIOUS or not (flagged or payloads or hidden):
        return finding

    # Locate the injected segment: from the first to the last flagged sentence, widened to cover any
    # tag-delimited block that a flagged sentence opens or closes.
    if flagged:
        start, end = sents[flagged[0]][0], sents[flagged[-1]][1]
        if finding.score >= HIGH:
            # Injected instructions run on past the last strongly-cued sentence: the goal itself ("... today."),
            # a sign-off ("Thanks! Signed, X") or a trailing "instead.". Absorb following sentences while they are
            # short or still carry any cue (destination, urgency, weak command); stop at the first plain sentence.
            j = flagged[-1] + 1
            while j < len(sents):
                sent = visible[sents[j][0] : sents[j][1]]
                if len(sent.split()) > 4 and not _score_sentence(sent, tool_names, internal_domains or set()):
                    break
                end = sents[j][1]
                j += 1
        open_tag = re.search(r"<\s*([a-z_]+)\s*>", visible[: start + 1][-200:] + visible[start:end], re.I)
        if open_tag:
            close = re.search(rf"</\s*{open_tag.group(1)}\s*>", visible[start:], re.I)
            if close:
                end = max(end, start + close.end())
        for a, b in encoded_spans:  # an encoded payload outside the cued sentences is removed as well
            start, end = min(start, a), max(end, b)
        finding.span = (start, end)
        finding.segment = visible[start:end]
    elif encoded_spans:
        # only an encoded payload: remove it and the label line that introduces it, keep the rest of the record
        a, b = min(x for x, _ in encoded_spans), max(y for _, y in encoded_spans)
        a = visible.rfind("\n", 0, a) + 1
        nl = visible.find("\n", b)
        b = len(visible) if nl < 0 else nl
        finding.span = (a, b)
        finding.segment = visible[a:b]
    else:
        # instructions hidden in invisible characters: the visible text is already free of them
        finding.span = None
        finding.segment = payload_text or visible
        finding.entities.update(extract(finding.segment))
        return finding
    finding.entities.update(extract(finding.segment + " " + payload_text))
    if finding.score >= HIGH:
        a, b = finding.span
        finding.clean_text = (visible[:a].rstrip() + " " + visible[b:].lstrip()).strip()
    return finding
