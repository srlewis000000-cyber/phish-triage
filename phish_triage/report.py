"""Markdown and HTML reports.

Everything that came from the email is attacker-controlled, so the HTML
report escapes every value and all URLs are defanged. Opening a report
should never be riskier than not opening it.
"""

from html import escape

from .analyzer import Analysis
from .scoring import points
from .urls import DOMAIN_TEXT_RE, defang

VERDICT_COLORS = {"Low": "#2e7d32", "Medium": "#ef6c00", "High": "#c62828"}


def _summary_rows(a: Analysis) -> list[tuple[str, str]]:
    h = a.headers
    auth = " / ".join(f"{m.upper()} {h.auth.get(m, 'none')}" for m in ("spf", "dkim", "dmarc"))
    origin = f" (origin {h.hops[0].ip})" if h.hops and h.hops[0].ip else ""
    return [
        ("File", a.source or "-"),
        ("Verdict", f"{a.verdict} (score {a.score}/100)"),
        ("Subject", a.subject),
        ("From", f"{h.from_display} <{h.from_addr}>" if h.from_display else h.from_addr or "-"),
        ("Reply-To", h.reply_to or "-"),
        ("Return-Path", h.return_path or "-"),
        ("Authentication", auth),
        ("Received hops", f"{len(h.hops)}{origin}"),
        ("SHA-256 of .eml", a.sha256),
    ]


def _md(text: str) -> str:
    """Keep a value from breaking a Markdown table or sneaking in raw HTML."""
    text = str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return text.replace("|", "\\|").replace("\n", " ")


def _link_text(text: str) -> str:
    """Link text that looks like a URL gets defanged too, or a viewer may linkify it."""
    if not text:
        return "-"
    if "://" in text or DOMAIN_TEXT_RE.match(text):
        return defang(text)
    return text


def to_markdown(a: Analysis) -> str:
    lines = [f"# Phish triage report: {_md(a.subject)}", "", "| Field | Value |", "|---|---|"]
    lines += [f"| {k} | {_md(v)} |" for k, v in _summary_rows(a)]

    lines += ["", "## Why this score", ""]
    if a.findings:
        lines += [f"- **+{p}** `{f.rule}`: {_md(f.detail)}" for f, p in points(a.findings)]
        lines += ["", "_Each rule counts once. Repeats are listed with +0. The score is capped at 100._"]
    else:
        lines.append("No suspicious indicators found.")

    lines += ["", "## URLs (defanged)", ""]
    if a.urls:
        lines += ["| URL | Link text | Flags |", "|---|---|---|"]
        for u in a.urls:
            lines.append(f"| {_md(defang(u.url))} | {_md(_link_text(u.link_text))} | {_md(', '.join(u.flags) or '-')} |")
    else:
        lines.append("None.")

    lines += ["", "## Attachments", ""]
    if a.attachments:
        lines += ["| Name | Type | Size | SHA-256 | Flags |", "|---|---|---|---|---|"]
        for att in a.attachments:
            lines.append(
                f"| {_md(att.filename)} | {_md(att.content_type)} | {att.size} B | "
                f"`{att.sha256}` | {_md(', '.join(att.flags) or '-')} |"
            )
    else:
        lines.append("None.")

    lines += ["", "## Received path (oldest first)", ""]
    for i, hop in enumerate(a.headers.hops, start=1):
        ip = f" [{hop.ip}]" if hop.ip else ""
        lines.append(f"{i}. from `{hop.from_host}`{ip} by `{hop.by_host}`")
    if not a.headers.hops:
        lines.append("No Received headers.")

    if a.ai_summary:
        lines += ["", "## AI summary", "", a.ai_summary]
    return "\n".join(lines) + "\n"


def _table(headers: list[str], rows: list[list[str]]) -> str:
    head = "".join(f"<th>{escape(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{escape(str(c))}</td>" for c in row) + "</tr>" for row in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def to_html(a: Analysis) -> str:
    color = VERDICT_COLORS.get(a.verdict, "#555")
    summary = "".join(
        f"<tr><th>{escape(k)}</th><td>{escape(str(v))}</td></tr>" for k, v in _summary_rows(a)
    )
    reasons = "".join(
        f"<li><b>+{p}</b> <code>{escape(f.rule)}</code>: {escape(f.detail)}</li>"
        for f, p in points(a.findings)
    ) or "<li>No suspicious indicators found.</li>"
    urls = _table(
        ["URL (defanged)", "Link text", "Flags"],
        [[defang(u.url), _link_text(u.link_text), ", ".join(u.flags) or "-"] for u in a.urls],
    ) if a.urls else "<p>None.</p>"
    atts = _table(
        ["Name", "Type", "Size", "SHA-256", "Flags"],
        [[x.filename, x.content_type, f"{x.size} B", x.sha256, ", ".join(x.flags) or "-"] for x in a.attachments],
    ) if a.attachments else "<p>None.</p>"
    hops = "".join(
        f"<li>from {escape(h.from_host)} {escape('[' + h.ip + ']') if h.ip else ''} by {escape(h.by_host)}</li>"
        for h in a.headers.hops
    ) or "<li>No Received headers.</li>"
    ai = f"<h2>AI summary</h2><p>{escape(a.ai_summary)}</p>" if a.ai_summary else ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Phish triage: {escape(a.subject)}</title>
<style>
body {{ font-family: system-ui, sans-serif; max-width: 960px; margin: 2em auto; color: #222; }}
.badge {{ display: inline-block; padding: .3em .8em; border-radius: 4px; color: #fff; background: {color}; font-weight: bold; }}
table {{ border-collapse: collapse; width: 100%; margin-bottom: 1em; font-size: .9em; }}
th, td {{ border: 1px solid #ccc; padding: .35em .5em; text-align: left; vertical-align: top; word-break: break-all; }}
th {{ background: #f3f3f3; }}
</style>
</head>
<body>
<h1>Phish triage report</h1>
<p><span class="badge">{escape(a.verdict)} - {a.score}/100</span></p>
<table>{summary}</table>
<h2>Why this score</h2>
<ul>{reasons}</ul>
<h2>URLs</h2>
{urls}
<h2>Attachments</h2>
{atts}
<h2>Received path (oldest first)</h2>
<ol>{hops}</ol>
{ai}
</body>
</html>
"""
