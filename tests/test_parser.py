from conftest import SAMPLES, make_email

from phish_triage.parser import html_to_text, parse_bytes, parse_file, visible_text


def test_parses_sample_with_attachments():
    parsed = parse_file(SAMPLES / "phish_invoice_attachment.eml")
    assert parsed.subject == "Payment overdue: Invoice #4471"
    names = [a.filename for a in parsed.attachments]
    assert names == ["Invoice_4471.pdf.exe", "Remittance_Advice.docm"]
    assert parsed.attachments[0].data.startswith(b"MZ")
    assert len(parsed.text_parts) == 1


def test_html_and_text_parts_are_separated():
    parsed = make_email(text="plain body", html="<p>html <b>body</b></p>")
    assert "plain body" in parsed.text_parts[0]
    assert "<b>body</b>" in parsed.html_parts[0]
    assert "html body" in visible_text(parsed)


def test_html_to_text_skips_script_and_style():
    html = "<style>p{color:red}</style><p>Hello</p><script>alert(1)</script><p>there</p>"
    assert html_to_text(html) == "Hello there"


def test_bad_charset_does_not_crash():
    raw = (
        b"From: a@example.com\r\nSubject: x\r\nContent-Type: text/plain; charset=not-a-charset\r\n"
        b"\r\nbody text \xff\r\n"
    )
    parsed = parse_bytes(raw)
    assert "body text" in parsed.text_parts[0]


def test_sha256_is_of_raw_bytes():
    import hashlib

    raw = (SAMPLES / "benign_newsletter.eml").read_bytes()
    assert parse_bytes(raw).sha256 == hashlib.sha256(raw).hexdigest()
