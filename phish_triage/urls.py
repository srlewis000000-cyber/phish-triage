"""Find every URL in the message and check it for common phishing tricks."""

import ipaddress
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urlsplit

from .findings import Finding
from .lookalike import BRAND_DOMAINS, check_domain, decode_punycode, registered_domain
from .parser import ParsedEmail

URL_RE = re.compile(r"https?://[^\s<>\"'()\[\]{}]+", re.IGNORECASE)
# Link text that is itself a URL or a bare domain, e.g. "www.example-bank.com/login"
DOMAIN_TEXT_RE = re.compile(r"^(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#]\S*)?$", re.IGNORECASE)

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "t.ly", "tiny.cc",
}


@dataclass
class UrlInfo:
    url: str
    host: str
    source: str              # "text", "html-link" or "html-form"
    link_text: str = ""
    flags: list[str] = field(default_factory=list)


class _LinkCollector(HTMLParser):
    """Collect <a href> targets with their visible text, plus <form action>."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str, str]] = []  # (url, text, source)
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and attrs.get("href"):
            self._href = attrs["href"].strip()
            self._text = []
        elif tag == "form" and attrs.get("action"):
            self.links.append((attrs["action"].strip(), "", "html-form"))

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            text = " ".join("".join(self._text).split())
            self.links.append((self._href, text, "html-link"))
            self._href = None


def extract_urls(parsed: ParsedEmail) -> list[UrlInfo]:
    seen: set[tuple[str, str]] = set()
    found: list[UrlInfo] = []

    def add(url: str, text: str, source: str) -> None:
        url = url.rstrip(".,;:!?")
        if not url.lower().startswith(("http://", "https://")):
            return  # skip mailto:, tel:, anchors
        key = (url, text)
        if key in seen:
            return
        seen.add(key)
        found.append(UrlInfo(url=url, host=host_of(url), source=source, link_text=text))

    for html in parsed.html_parts:
        collector = _LinkCollector()
        collector.feed(html)
        for url, text, source in collector.links:
            add(url, text, source)
    linked = {u.url for u in found}
    for text in parsed.text_parts:
        for match in URL_RE.findall(text):
            if match.rstrip(".,;:!?") not in linked:
                add(match, "", "text")
    return found


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def as_ip(host: str) -> str | None:
    """Return the IP if host is an IP literal, including the decimal form
    (http://3221225985/ is 192.0.2.1). Otherwise None."""
    try:
        if host.isdigit():
            return str(ipaddress.ip_address(int(host)))
        return str(ipaddress.ip_address(host))
    except ValueError:
        return None


def check_url(info: UrlInfo, brands: list[str]) -> list[Finding]:
    findings = []
    host = info.host
    shown = defang(info.url)

    def flag(rule: str, detail: str) -> None:
        info.flags.append(rule)
        findings.append(Finding(rule, "url", f"{detail}: {shown}"))

    try:
        has_userinfo = urlsplit(info.url).username is not None
    except ValueError:
        has_userinfo = False
    if has_userinfo:
        flag("url_userinfo", f"URL hides the real host ({host}) after an '@'")

    shown_match = DOMAIN_TEXT_RE.match(info.link_text)
    if shown_match and host:
        shown_domain = registered_domain(shown_match.group(1))
        if shown_domain != registered_domain(host):
            flag("url_text_mismatch", f"Link text says {shown_domain} but the link goes to {host}")

    ip = as_ip(host)
    if ip:
        flag("url_ip_literal", f"Link points to a raw IP address ({ip})")
        return findings  # the domain checks below do not apply to an IP

    if host in SHORTENERS or registered_domain(host) in SHORTENERS:
        flag("url_shortener", "Link uses a URL shortener that hides the destination")

    if any(label.startswith("xn--") for label in host.split(".")):
        flag("url_punycode", f"Punycode domain, displays as '{decode_punycode(host)}'")

    reason = check_domain(host, brands)
    if reason:
        flag("url_lookalike", f"Look-alike domain, {reason}")
    return findings


def check_urls(parsed: ParsedEmail, brands: list[str] | None = None) -> tuple[list[UrlInfo], list[Finding]]:
    brands = BRAND_DOMAINS if brands is None else brands
    urls = extract_urls(parsed)
    findings: list[Finding] = []
    for info in urls:
        findings.extend(check_url(info, brands))
    return urls, findings


def defang(url: str) -> str:
    """Make a URL safe to paste in a report or ticket (not clickable)."""
    scheme, sep, rest = url.partition("://")
    if not sep:
        return url.replace(".", "[.]")
    netloc, slash, path = rest.partition("/")
    scheme = scheme.lower().replace("http", "hxxp")
    return f"{scheme}://{netloc.replace('.', '[.]')}{slash}{path}"
