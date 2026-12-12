"""Command-line entry point: python -m phish_triage <file.eml>"""

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .ai_summary import summarize
from .analyzer import analyze_file
from .report import to_html, to_markdown
from .scoring import points


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="phish-triage",
        description="Score a suspicious .eml file and explain the score.",
    )
    p.add_argument("eml", type=Path, help="path to the .eml file")
    p.add_argument("-o", "--out-dir", type=Path, default=Path("reports"),
                   help="where to write reports (default: reports/)")
    p.add_argument("-f", "--format", choices=["md", "html", "both", "none"], default="both",
                   help="report format to write (default: both)")
    p.add_argument("--json", action="store_true",
                   help="print the extracted indicators as JSON instead of the text summary")
    p.add_argument("--ai-summary", action="store_true",
                   help="add a 3-sentence Claude summary (needs ANTHROPIC_API_KEY)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # Decoded punycode can contain characters a Windows console can't print.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    if not args.eml.is_file():
        print(f"error: {args.eml} is not a file", file=sys.stderr)
        return 1

    analysis = analyze_file(args.eml)
    if args.ai_summary:
        analysis.ai_summary = summarize(analysis.indicators())

    written = []
    if args.format != "none":
        args.out_dir.mkdir(parents=True, exist_ok=True)
        stem = args.eml.stem
        if args.format in ("md", "both"):
            path = args.out_dir / f"{stem}.md"
            path.write_text(to_markdown(analysis), encoding="utf-8")
            written.append(path)
        if args.format in ("html", "both"):
            path = args.out_dir / f"{stem}.html"
            path.write_text(to_html(analysis), encoding="utf-8")
            written.append(path)

    if args.json:
        data = analysis.indicators()
        if analysis.ai_summary:
            data["ai_summary"] = analysis.ai_summary
        print(json.dumps(data, indent=2))
        return 0

    print(f"{args.eml.name}: {analysis.verdict.upper()} risk (score {analysis.score}/100)")
    for f, p in points(analysis.findings):
        print(f"  +{p:<3} {f.detail}")
    if not analysis.findings:
        print("  no suspicious indicators found")
    if analysis.ai_summary:
        print(f"\nAI summary: {analysis.ai_summary}")
    for path in written:
        print(f"report: {path}")
    return 0
