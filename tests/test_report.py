from conftest import SAMPLES, make_email

from phish_triage.analyzer import analyze, analyze_file
from phish_triage.report import to_html, to_markdown


def test_markdown_report_lists_reasons_and_defanged_urls():
    md = to_markdown(analyze_file(SAMPLES / "phish_credential_lure.eml"))
    assert "| Verdict | High (score 100/100) |" in md
    assert "`sender_lookalike`" in md
    assert "hxxp://examp1e-bank[.]com[.]account-verify[.]example[.]net/login" in md
    assert "http://examp1e-bank" not in md  # nothing clickable


def test_html_report_escapes_attacker_content():
    parsed = make_email(
        headers={"Subject": "<script>alert('x')</script>"},
        html='<a href="http://192.0.2.5/">"><img src=x onerror=alert(1)></a>',
    )
    html = to_html(analyze(parsed))
    assert "<script>alert" not in html
    assert "&lt;script&gt;" in html
    assert "<img src=x" not in html


def test_markdown_escapes_pipes_and_angle_brackets():
    parsed = make_email(headers={"Subject": "a | b <b>bold</b>"})
    md = to_markdown(analyze(parsed))
    assert r"| Subject | a \| b &lt;b&gt;bold&lt;/b&gt; |" in md


def test_ai_summary_section_only_when_present():
    analysis = analyze_file(SAMPLES / "benign_newsletter.eml")
    assert "AI summary" not in to_markdown(analysis)
    analysis.ai_summary = "Looks like a normal newsletter."
    assert "## AI summary" in to_markdown(analysis)
    assert "Looks like a normal newsletter." in to_html(analysis)


def test_link_text_that_looks_like_a_url_is_defanged():
    md = to_markdown(analyze_file(SAMPLES / "phish_credential_lure.eml"))
    assert "| hxxps://www[.]example-bank[.]com/login | url_text_mismatch" in md
    assert "https://" not in md
