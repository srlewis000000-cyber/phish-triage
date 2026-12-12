"""Turn findings into a 0-100 score and a Low / Medium / High verdict."""

from .findings import Finding

# Points per rule. A rule counts once no matter how many times it fires,
# so ten shady links do not drown out everything else. Every instance is
# still listed in the report.
WEIGHTS: dict[str, int] = {
    # headers
    "sender_lookalike": 30,
    "display_name_spoof": 20,
    "dmarc_fail": 20,
    "spf_fail": 15,
    "dkim_fail": 15,
    "reply_to_mismatch": 15,
    "return_path_mismatch": 10,
    "missing_from": 10,
    "auth_missing": 5,
    "no_received_hops": 5,
    # urls
    "url_lookalike": 30,
    "url_text_mismatch": 25,
    "url_ip_literal": 20,
    "url_userinfo": 20,
    "url_punycode": 15,
    "url_shortener": 10,
    # attachments
    "attachment_executable": 35,
    "attachment_type_mismatch": 30,
    "attachment_double_extension": 25,
    "attachment_disk_image": 25,
    "attachment_macro": 25,
    "attachment_archive": 5,
    # content
    "credential_lure": 15,
    "payment_request": 15,
    "urgency_language": 10,
    "secrecy_request": 10,
    "generic_greeting": 5,
}

MEDIUM_AT = 30
HIGH_AT = 60
MAX_SCORE = 100


def weight_of(rule: str) -> int:
    return WEIGHTS.get(rule, 0)


def points(findings: list[Finding]) -> list[tuple[Finding, int]]:
    """Pair each finding with the points it added. Repeats of a rule add 0."""
    seen: set[str] = set()
    paired = []
    for f in findings:
        paired.append((f, 0 if f.rule in seen else weight_of(f.rule)))
        seen.add(f.rule)
    return paired


def score(findings: list[Finding]) -> tuple[int, str]:
    total = min(MAX_SCORE, sum(p for _, p in points(findings)))
    return total, verdict_for(total)


def verdict_for(total: int) -> str:
    if total >= HIGH_AT:
        return "High"
    if total >= MEDIUM_AT:
        return "Medium"
    return "Low"


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Heaviest reasons first, so the report leads with what matters."""
    return sorted(findings, key=lambda f: (-weight_of(f.rule), f.rule))
