from conftest import make_email

from phish_triage.headers import check_headers, parse_auth_results, parse_hops

AUTH_PASS = "mx.example.org; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass"
HOP = "from mail.example.com (mail.example.com [192.0.2.25]) by mx.example.org; Mon, 7 Dec 2026 09:15:02 -0700"


def rules(headers):
    base = {"Authentication-Results": AUTH_PASS, "Received": HOP}
    base.update(headers)
    _, findings = check_headers(make_email(headers=base))
    return {f.rule for f in findings}


def test_clean_headers_have_no_findings():
    assert rules({}) == set()


def test_reply_to_on_other_domain():
    assert "reply_to_mismatch" in rules({"Reply-To": "someone@example.net"})


def test_reply_to_on_subdomain_of_same_org_is_fine():
    assert "reply_to_mismatch" not in rules({"Reply-To": "support@help.example.com"})


def test_return_path_mismatch():
    assert "return_path_mismatch" in rules({"Return-Path": "<bounce@example.net>"})
    assert "return_path_mismatch" not in rules({"Return-Path": "<bounce@mail.example.com>"})


def test_parse_auth_results_first_value_wins():
    values = ["mx.example.org; spf=softfail; dkim=fail; dmarc=fail", "other; spf=pass"]
    assert parse_auth_results(values) == {"spf": "softfail", "dkim": "fail", "dmarc": "fail"}


def test_auth_failures_become_findings():
    found = rules({"Authentication-Results": "mx.example.org; spf=softfail; dkim=fail; dmarc=fail"})
    assert {"spf_fail", "dkim_fail", "dmarc_fail"} <= found


def test_missing_auth_results():
    found = rules({"Authentication-Results": None})
    assert "auth_missing" in found


def test_hops_are_oldest_first():
    newest = "from mx.example.org (mx.example.org [192.0.2.10]) by inbox.example.org; date"
    oldest = "from sender.example.com (unknown [192.0.2.77]) by mx.example.org; date"
    hops = parse_hops([newest, oldest])
    assert [h.from_host for h in hops] == ["sender.example.com", "mx.example.org"]
    assert hops[0].ip == "192.0.2.77"


def test_no_received_headers():
    assert "no_received_hops" in rules({"Received": None})


def test_display_name_with_a_different_address():
    found = rules({"From": '"support@example-bank.com" <attacker@example.net>'})
    assert "display_name_spoof" in found


def test_display_name_using_a_brand():
    assert "display_name_spoof" in rules({"From": "Example Bank Support <help@example.net>"})
    assert "display_name_spoof" not in rules({"From": "Example Bank Support <help@example-bank.com>"})


def test_lookalike_sender_domain():
    found = rules({"From": "Security <alerts@examp1e-bank.com>"})
    assert "sender_lookalike" in found


def test_lookalike_reply_to_domain():
    info, findings = check_headers(make_email(headers={
        "Reply-To": "help@example-paay.com", "Received": HOP, "Authentication-Results": AUTH_PASS,
    }))
    assert info.reply_to == "help@example-paay.com"
    assert any(f.rule == "sender_lookalike" and "Reply-To" in f.detail for f in findings)
