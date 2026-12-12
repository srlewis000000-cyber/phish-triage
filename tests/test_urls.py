import pytest
from conftest import make_email

from phish_triage.lookalike import BRAND_DOMAINS
from phish_triage.urls import UrlInfo, as_ip, check_url, check_urls, defang, extract_urls, host_of


def flags_for(url, text=""):
    info = UrlInfo(url=url, host=host_of(url), source="test", link_text=text)
    check_url(info, BRAND_DOMAINS)
    return set(info.flags)


def test_extracts_links_from_html_and_text_without_duplicates():
    parsed = make_email(
        text="Go to https://www.example.com/a. Or https://www.example.com/b",
        html='<a href="https://www.example.com/a">click</a> <a href="mailto:x@example.com">mail</a>',
    )
    urls = extract_urls(parsed)
    assert [(u.url, u.link_text) for u in urls] == [
        ("https://www.example.com/a", "click"),
        ("https://www.example.com/b", ""),
    ]


def test_form_action_is_collected():
    parsed = make_email(html='<form action="http://192.0.2.9/post"><input name="pw"></form>')
    assert [u.source for u in extract_urls(parsed)] == ["html-form"]


def test_clean_url_has_no_flags():
    assert flags_for("https://www.example.com/news", "Read more") == set()


def test_ip_literal():
    assert flags_for("http://192.0.2.45/login") == {"url_ip_literal"}


def test_decimal_ip_is_still_an_ip():
    assert as_ip("3221225985") == "192.0.2.1"
    assert as_ip("example.com") is None


def test_userinfo_trick():
    assert flags_for("http://example-bank.com@192.0.2.45/verify") == {"url_userinfo", "url_ip_literal"}


@pytest.mark.parametrize("url", ["https://bit.ly/abc123", "http://tinyurl.com/xyz"])
def test_shorteners(url):
    assert "url_shortener" in flags_for(url)


def test_punycode_lookalike():
    host = "\u0435xample-bank.com".encode("idna").decode()
    assert flags_for(f"https://{host}/login") == {"url_punycode", "url_lookalike"}


def test_link_text_that_shows_a_different_domain():
    found = flags_for("http://login.example.net/x", "https://www.example-bank.com/login")
    assert "url_text_mismatch" in found


def test_link_text_on_same_domain_is_fine():
    assert flags_for("https://www.example.com/a", "example.com/a") == set()


def test_check_urls_returns_findings_with_defanged_url():
    parsed = make_email(html='<a href="http://192.0.2.45/x">Track</a>')
    urls, findings = check_urls(parsed)
    assert len(urls) == 1
    assert findings[0].rule == "url_ip_literal"
    assert "hxxp://192[.]0[.]2[.]45/x" in findings[0].detail


def test_defang():
    assert defang("https://www.example.com/a.b?c=d.e") == "hxxps://www[.]example[.]com/a.b?c=d.e"
    assert defang("example.com") == "example[.]com"
