import pytest

from phish_triage.lookalike import check_domain, decode_punycode, levenshtein, registered_domain


@pytest.mark.parametrize("a,b,expected", [
    ("kitten", "sitting", 3),
    ("example-bank.com", "example-bank.com", 0),
    ("example-bank.com", "exmple-bank.com", 1),
    ("", "abc", 3),
])
def test_levenshtein(a, b, expected):
    assert levenshtein(a, b) == expected


def test_real_brand_and_its_subdomains_are_fine():
    assert check_domain("example-bank.com") is None
    assert check_domain("login.example-bank.com") is None


def test_unrelated_domain_is_fine():
    assert check_domain("example.org") is None
    assert check_domain("news.example.com") is None


@pytest.mark.parametrize("host", ["examp1e-bank.com", "exarnple-bank.com", "examp1e-pay.com"])
def test_homoglyph_swaps_are_caught(host):
    reason = check_domain(host)
    assert reason and "look-alike characters" in reason


def test_small_typo_is_caught_by_edit_distance():
    reason = check_domain("example-bnak.com")
    assert reason and "2 character edit" in reason


def test_cyrillic_punycode_is_caught():
    # "еxample-bank.com" with a Cyrillic first letter
    host = "\u0435xample-bank.com".encode("idna").decode()
    assert host.startswith("xn--")
    assert decode_punycode(host) == "\u0435xample-bank.com"
    assert "look-alike" in check_domain(host)


def test_brand_name_in_someone_elses_domain():
    reason = check_domain("example-bank.com.secure-login.example.net")
    assert reason and "registered under 'example.net'" in reason


def test_only_listed_brands_count():
    assert check_domain("examp1e-pay.com", brands=["example-bank.com"]) is None
    assert check_domain("examp1e-pay.com", brands=["example-pay.com"]) is not None


def test_registered_domain_is_last_two_labels():
    assert registered_domain("a.b.Example.COM.") == "example.com"
