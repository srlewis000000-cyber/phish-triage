from email.message import EmailMessage
from pathlib import Path

import pytest

from phish_triage.parser import parse_bytes

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def make_email(headers=None, text=None, html=None, attachments=()):
    """Build a parsed email in memory so each test controls one detail."""
    msg = EmailMessage()
    base = {"From": "Sender <sender@example.com>", "To": "alex@example.org", "Subject": "Test"}
    base.update(headers or {})
    for name, value in base.items():
        if isinstance(value, list):
            for v in value:
                msg[name] = v
        elif value is not None:
            msg[name] = value
    msg.set_content(text or "Hello.")
    if html:
        msg.add_alternative(html, subtype="html")
    for filename, data, ctype in attachments:
        maintype, subtype = ctype.split("/")
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=filename)
    return parse_bytes(msg.as_bytes())


@pytest.fixture
def email_factory():
    return make_email
