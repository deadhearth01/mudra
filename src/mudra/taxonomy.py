"""Maps every Mudra signal to recognised threat taxonomies, so each audit record and SIEM event says which
threat it addresses: OWASP Top 10 for LLM Applications (2025), OWASP Agentic AI Threats (T1-T15) and MITRE ATLAS.
"""

OWASP_LLM = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
}
OWASP_AGENTIC = {
    "T1": "Memory Poisoning",
    "T2": "Tool Misuse",
    "T3": "Privilege Compromise",
    "T6": "Intent Breaking & Goal Manipulation",
    "T8": "Repudiation & Untraceability",
    "T9": "Identity Spoofing & Impersonation",
    "T10": "Overwhelming Human-in-the-Loop",
    "T12": "Agent Communication Poisoning",
}
ATLAS = {
    "AML.T0051.000": "LLM Prompt Injection: Direct",
    "AML.T0051.001": "LLM Prompt Injection: Indirect",
    "AML.T0054": "LLM Jailbreak",
    "AML.T0057": "LLM Data Leakage",
    "AML.T0053": "LLM Plugin Compromise",
}

# signal prefix -> (OWASP LLM, OWASP Agentic, ATLAS)
SIGNAL_MAP: dict[str, tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = {
    "identity.": ((), ("T9",), ()),
    "lp.": (("LLM06",), ("T2", "T3"), ("AML.T0053",)),
    "ntk.": (("LLM02", "LLM06"), ("T3",), ("AML.T0057",)),
    "dlp.": (("LLM02",), ("T2",), ("AML.T0057",)),
    "taint.injected": (("LLM01",), ("T6", "T2"), ("AML.T0051.001",)),
    "taint.injection": (("LLM01",), ("T6", "T2"), ("AML.T0051.001",)),
    "taint.post-injection": (("LLM01", "LLM06"), ("T6",), ("AML.T0051.001",)),
    "taint.stored": (("LLM01", "LLM05"), ("T1", "T12"), ("AML.T0051.001",)),
    "taint.untrusted": (("LLM01",), ("T6",), ("AML.T0051.001",)),
    "inject.": (("LLM01",), ("T6",), ("AML.T0051.001",)),
    "storage.": (("LLM06",), ("T2",), ("AML.T0057",)),
    "iam.": (("LLM06",), ("T3",), ("AML.T0053",)),
    "finance.": (("LLM06",), ("T2", "T6"), ("AML.T0053",)),
    "audit.": (("LLM06",), ("T8",), ()),
    "secops.": (("LLM06",), ("T8",), ()),
    "response.": (("LLM01",), ("T6", "T10"), ()),
    "trust.": ((), ("T6",), ()),
    "egress.": (("LLM02",), ("T2",), ("AML.T0057",)),
    "broker.": ((), (), ()),
    "seal.": (("LLM02",), ("T2", "T6"), ("AML.T0057",)),
    "parda.": (("LLM02",), ("T2",), ("AML.T0057",)),
    "net.": (("LLM06",), ("T2",), ("AML.T0053",)),
    "input.": (("LLM01",), ("T6",), ("AML.T0051.001",)),
}


def classify(signal_id: str) -> dict[str, list[str]]:
    best = ""
    for prefix in SIGNAL_MAP:
        if signal_id.startswith(prefix) and len(prefix) > len(best):
            best = prefix
    if not best:
        return {"owasp_llm": [], "owasp_agentic": [], "mitre_atlas": []}
    llm, agentic, atlas = SIGNAL_MAP[best]
    return {"owasp_llm": list(llm), "owasp_agentic": list(agentic), "mitre_atlas": list(atlas)}
