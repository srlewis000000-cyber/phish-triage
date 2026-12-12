"""Header checks: sender mismatches, SPF/DKIM/DMARC results and Received hops."""

import re
from dataclasses import dataclass, field
from email.utils import parseaddr

from .findings import Finding
from .lookalike import BRAND_DOMAINS, check_domain, normalize_homoglyphs, registered_domain
from .parser import ParsedEmail

AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
HOP_FROM_RE = re.compile(r"\bfrom\s+([^\s(;]+)", re.IGNORECASE)
HOP_BY_RE = re.compile(r"\bby\s+([^\s(;]+)", re.IGNORECASE)
HOP_IP_RE = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]+:[0-9a-f:]*)\]", re.IGNORECASE)
EMAIL_IN_TEXT_RE = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")

FAILING_RESULTS = {
    "spf": {"fail", "softfail"},
    "dkim": {"fail"},
    "dmarc": {"fail"},
}


@dataclass
class Hop:
    from_host: str
    by_host: str
    ip: str


@dataclass
class HeaderInfo:
    from_addr: str = ""
    from_display: str = ""
    reply_to: str = ""
    return_path: str = ""
    auth: dict[str, str] = field(default_factory=dict)
    hops: list[Hop] = field(default_factory=list)  # oldest hop first

    @property
    def from_domain(self) -> str:
        return domain_of(self.from_addr)


def domain_of(address: str) -> str:
    return address.rpartition("@")[2].lower().strip("<> ") if "@" in address else ""


def parse_auth_results(values: list[str]) -> dict[str, str]:
    """Pull spf/dkim/dmarc results out of Authentication-Results headers.

    If a header lists a mechanism twice, the first result wins. Only the
    topmost header is trustworthy in real life (it is added by our own
    server), which is why it comes first in the list.
    """
    results: dict[str, str] = {}
    for value in values:
        for mechanism, result in AUTH_RE.findall(value):
            results.setdefault(mechanism.lower(), result.lower())
    return results


def parse_hops(received_values: list[str]) -> list[Hop]:
    hops = []
    # Each server adds its Received header on top, so reverse to get oldest first.
    for value in reversed(received_values):
        from_match = HOP_FROM_RE.search(value)
        by_match = HOP_BY_RE.search(value)
        ip_match = HOP_IP_RE.search(value)
        hops.append(Hop(
            from_host=from_match.group(1) if from_match else "?",
            by_host=by_match.group(1) if by_match else "?",
            ip=ip_match.group(1) if ip_match else "",
        ))
    return hops


def check_headers(parsed: ParsedEmail, brands: list[str] | None = None) -> tuple[HeaderInfo, list[Finding]]:
    brands = BRAND_DOMAINS if brands is None else brands
    msg = parsed.message
    display, from_addr = parseaddr(parsed.header("From"))
    info = HeaderInfo(
        from_addr=from_addr.lower(),
        from_display=display,
        reply_to=parseaddr(parsed.header("Reply-To"))[1].lower(),
        return_path=parseaddr(parsed.header("Return-Path"))[1].lower(),
        auth=parse_auth_results([str(v) for v in msg.get_all("Authentication-Results", [])]),
        hops=parse_hops([str(v) for v in msg.get_all("Received", [])]),
    )
    findings: list[Finding] = []
    from_domain = info.from_domain

    if not from_domain:
        findings.append(Finding("missing_from", "header", "From header has no usable address"))

    reply_domain = domain_of(info.reply_to)
    if from_domain and reply_domain and registered_domain(reply_domain) != registered_domain(from_domain):
        findings.append(Finding(
            "reply_to_mismatch", "header",
            f"Reply-To goes to {reply_domain}, but the mail claims to be from {from_domain}",
        ))

    return_domain = domain_of(info.return_path)
    if from_domain and return_domain and registered_domain(return_domain) != registered_domain(from_domain):
        findings.append(Finding(
            "return_path_mismatch", "header",
            f"Return-Path domain {return_domain} does not match From domain {from_domain}",
        ))

    for mechanism, bad in FAILING_RESULTS.items():
        result = info.auth.get(mechanism)
        if result in bad:
            findings.append(Finding(f"{mechanism}_fail", "header", f"{mechanism.upper()} result is '{result}'"))
    missing = [m.upper() for m in FAILING_RESULTS if info.auth.get(m, "none") == "none"]
    if missing:
        findings.append(Finding(
            "auth_missing", "header",
            f"No authentication result for: {', '.join(missing)}",
        ))

    findings.extend(_display_name_checks(info, brands))

    for label, domain in (("From", from_domain), ("Reply-To", reply_domain)):
        reason = check_domain(domain, brands) if domain else None
        if reason:
            findings.append(Finding("sender_lookalike", "header", f"{label} domain looks fake: {reason}"))

    if not info.hops:
        findings.append(Finding("no_received_hops", "header", "No Received headers, so the delivery path is unknown"))
    return info, findings


def _display_name_checks(info: HeaderInfo, brands: list[str]) -> list[Finding]:
    findings = []
    display = info.from_display
    from_domain = info.from_domain
    embedded = EMAIL_IN_TEXT_RE.search(display)
    if embedded and from_domain and embedded.group(1).lower() != from_domain:
        findings.append(Finding(
            "display_name_spoof", "header",
            f"Display name shows the address '{embedded.group(0)}' but the real sender is {info.from_addr}",
        ))
        return findings

    # "Example Bank Support" from a domain that is not example-bank.com
    squashed = normalize_homoglyphs("-".join(display.split()))
    for brand in brands:
        brand_name = brand.split(".")[0]
        if brand_name in squashed and registered_domain(from_domain) != brand:
            findings.append(Finding(
                "display_name_spoof", "header",
                f"Display name '{display}' uses the brand {brand} but the mail comes from {from_domain}",
            ))
            break
    return findings
