"""Load an .eml file into a simple structure the detectors can work with."""

import hashlib
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path


@dataclass
class Attachment:
    filename: str
    content_type: str
    data: bytes


@dataclass
class ParsedEmail:
    message: EmailMessage
    sha256: str
    text_parts: list[str] = field(default_factory=list)
    html_parts: list[str] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)

    @property
    def subject(self) -> str:
        return str(self.message.get("Subject", "")).strip()

    def header(self, name: str) -> str:
        return str(self.message.get(name, "")).strip()


def parse_file(path: str | Path) -> ParsedEmail:
    return parse_bytes(Path(path).read_bytes())


def parse_bytes(raw: bytes) -> ParsedEmail:
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    parsed = ParsedEmail(message=msg, sha256=hashlib.sha256(raw).hexdigest())

    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if filename or part.get_content_disposition() == "attachment":
            parsed.attachments.append(Attachment(
                filename=filename or "(no name)",
                content_type=part.get_content_type(),
                data=part.get_payload(decode=True) or b"",
            ))
        elif part.get_content_type() == "text/plain":
            parsed.text_parts.append(_decode_text(part))
        elif part.get_content_type() == "text/html":
            parsed.html_parts.append(_decode_text(part))
    return parsed


def _decode_text(part: EmailMessage) -> str:
    try:
        return part.get_content()
    except (LookupError, UnicodeDecodeError):
        # Bad or unknown charset. Phishing mail does this a lot, so fall back
        # to a lossy decode instead of crashing.
        payload = part.get_payload(decode=True) or b""
        return payload.decode("utf-8", errors="replace")


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.chunks: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip:
            self.chunks.append(data)


def html_to_text(html: str) -> str:
    extractor = _TextExtractor()
    extractor.feed(html)
    return " ".join(" ".join(extractor.chunks).split())


def visible_text(parsed: ParsedEmail) -> str:
    """All human-readable body text: plain parts plus the text of HTML parts."""
    pieces = list(parsed.text_parts) + [html_to_text(h) for h in parsed.html_parts]
    return "\n".join(pieces)
