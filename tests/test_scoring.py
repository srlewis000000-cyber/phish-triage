from phish_triage.findings import Finding
from phish_triage.scoring import HIGH_AT, MEDIUM_AT, WEIGHTS, points, score, sort_findings, verdict_for


def f(rule):
    return Finding(rule, "test", rule)


def test_no_findings_is_low():
    assert score([]) == (0, "Low")


def test_rule_counts_once():
    total, _ = score([f("url_ip_literal"), f("url_ip_literal"), f("url_ip_literal")])
    assert total == WEIGHTS["url_ip_literal"]


def test_repeats_get_zero_points():
    paired = points([f("url_shortener"), f("url_shortener")])
    assert [p for _, p in paired] == [WEIGHTS["url_shortener"], 0]


def test_weights_add_up():
    total, verdict = score([f("reply_to_mismatch"), f("payment_request"), f("urgency_language")])
    assert total == 15 + 15 + 10
    assert verdict == "Medium"


def test_thresholds():
    assert verdict_for(MEDIUM_AT - 1) == "Low"
    assert verdict_for(MEDIUM_AT) == "Medium"
    assert verdict_for(HIGH_AT - 1) == "Medium"
    assert verdict_for(HIGH_AT) == "High"


def test_score_is_capped_at_100():
    total, verdict = score([f(rule) for rule in WEIGHTS])
    assert total == 100
    assert verdict == "High"


def test_unknown_rule_is_worth_nothing():
    assert score([f("made_up_rule")]) == (0, "Low")


def test_sort_puts_heaviest_first():
    ordered = sort_findings([f("generic_greeting"), f("attachment_executable"), f("url_shortener")])
    assert [x.rule for x in ordered] == ["attachment_executable", "url_shortener", "generic_greeting"]
