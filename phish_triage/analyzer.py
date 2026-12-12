"""Run every detector on one parsed email and collect the results."""

from dataclasses import dataclass
from pathlib import Path

from .attachments import AttachmentInfo, check_attachments
from .findings import Finding
from .headers import HeaderInfo, check_headers
from .keywords import check_keywords
from .parser import ParsedEmail, parse_file, visible_text
from .scoring import points, score, sort_findings
from .urls import UrlInfo, check_urls, defang


@dataclass
class Analysis:
    source: str
    subject: str
    sha256: str
    headers: HeaderInfo
    urls: list[UrlInfo]
    attachments: list[AttachmentInfo]
    findings: list[Finding]
    score: int
    verdict: str
    ai_summary: str = ""  # filled in by --ai-summary, or a note saying why it was skipped

    def indicators(self) -> dict:
        """Extracted indicators only. No body text and no raw headers.

        This is what --json prints and the only thing --ai-summary sends.
        """
        h = self.headers
        return {
            "verdict": self.verdict,
            "score": self.score,
            "sender_domain": h.from_domain,
            "reply_to_domain": h.reply_to.rpartition("@")[2],
            "return_path_domain": h.return_path.rpartition("@")[2],
            "authentication": h.auth,
            "received_hops": len(h.hops),
            "origin_ip": h.hops[0].ip if h.hops else "",
            "urls": [{"url": defang(u.url), "flags": u.flags} for u in self.urls],
            "attachments": [
                {"name": a.filename, "type": a.content_type, "sha256": a.sha256, "flags": a.flags}
                for a in self.attachments
            ],
            "findings": [
                {"rule": f.rule, "points": p, "detail": f.detail}
                for f, p in points(self.findings)
            ],
        }


def analyze(parsed: ParsedEmail, source: str = "", brands: list[str] | None = None) -> Analysis:
    header_info, findings = check_headers(parsed, brands)
    urls, url_findings = check_urls(parsed, brands)
    attachments, attachment_findings = check_attachments(parsed.attachments)
    findings += url_findings + attachment_findings
    findings += check_keywords(parsed.subject, visible_text(parsed))

    total, verdict = score(findings)
    return Analysis(
        source=source,
        subject=parsed.subject or "(no subject)",
        sha256=parsed.sha256,
        headers=header_info,
        urls=urls,
        attachments=attachments,
        findings=sort_findings(findings),
        score=total,
        verdict=verdict,
    )


def analyze_file(path: str | Path, brands: list[str] | None = None) -> Analysis:
    return analyze(parse_file(path), source=Path(path).as_posix(), brands=brands)
