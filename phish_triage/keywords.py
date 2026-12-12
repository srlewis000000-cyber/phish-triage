"""Wording heuristics: urgency, credential lures, payment requests and secrecy."""

import re

from .findings import Finding

# Each rule fires at most once and lists every phrase that matched.
KEYWORD_RULES: dict[str, tuple[str, list[str]]] = {
    "urgency_language": ("Pressure to act fast", [
        r"urgent(?:ly)?", r"immediately", r"right away", r"act now",
        r"within (?:24|48|12) hours", r"final (?:notice|warning)",
        r"expires? today", r"(?:will be|has been) (?:suspended|locked|closed|disabled)",
        r"as soon as possible", r"last chance",
    ]),
    "credential_lure": ("Asks for a login or account details", [
        r"verify your (?:account|identity|email)", r"confirm your (?:password|account|details)",
        r"(?:reset|update) your password", r"log ?in to (?:your account|restore|continue)",
        r"unusual sign-?in", r"validate your (?:credentials|mailbox)",
        r"update your (?:payment|billing) (?:details|information|method)",
        r"mailbox (?:is )?(?:full|over quota)",
    ]),
    "payment_request": ("Asks to move money", [
        r"wire transfer", r"gift cards?", r"bank details have changed",
        r"new bank account", r"payment (?:is )?overdue", r"outstanding invoice",
        r"process (?:this|the) payment",
    ]),
    "secrecy_request": ("Asks to keep it quiet", [
        r"keep this (?:between us|confidential|private)", r"do(?:n't| not) (?:tell|mention|share)",
        r"strictly confidential", r"i'?m in a meeting",
    ]),
    "generic_greeting": ("Generic greeting instead of a name", [
        r"dear (?:customer|user|client|member|account holder|valued customer)",
        r"hello user",
    ]),
}

_COMPILED = {
    rule: (label, [re.compile(rf"\b{p}\b", re.IGNORECASE) for p in patterns])
    for rule, (label, patterns) in KEYWORD_RULES.items()
}


def check_keywords(subject: str, body: str) -> list[Finding]:
    text = f"{subject}\n{body}"
    findings = []
    for rule, (label, patterns) in _COMPILED.items():
        hits = []
        for pattern in patterns:
            match = pattern.search(text)
            if match:
                hits.append(match.group(0).lower())
        if hits:
            quoted = ", ".join(f'"{h}"' for h in sorted(set(hits)))
            findings.append(Finding(rule, "content", f"{label}: {quoted}"))
    return findings
