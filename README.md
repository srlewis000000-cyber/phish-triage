# phish-triage

A command-line tool that reads a suspicious email (`.eml` file), gives it a Low / Medium / High risk score, and lists every reason behind the score. It also writes a Markdown and an HTML report you could attach to a ticket.

The analysis uses only the Python standard library. There is an optional `--ai-summary` flag that asks Claude for a 3-sentence analyst summary, but the tool works fully without it.

![CI](https://github.com/srlewis000000-cyber/phish-triage/actions/workflows/ci.yml/badge.svg)

## Why I built it

When someone reports a phishing email, the first look is usually the same checklist: who really sent it, did it pass SPF/DKIM/DMARC, where do the links actually go, and what are the attachments. I wanted to turn that checklist into code and make the tool show its work, so an analyst can agree or disagree with each point instead of trusting a single number.

## What it checks

| Area | Checks |
|---|---|
| Headers | From vs Reply-To vs Return-Path (compared by registered domain), SPF / DKIM / DMARC results from `Authentication-Results`, `Received` hops (oldest first, with the origin IP), display-name tricks, look-alike sender domains |
| URLs | Pulled from plain text and HTML. Link text that shows one domain but points to another, raw IP links (including the decimal form), the `user@host` trick, URL shorteners, punycode, look-alike domains |
| Look-alike domains | Edit distance (Levenshtein) and a homoglyph table (`1` for `l`, `rn` for `m`, Cyrillic `е` for `e`, and so on) against a small list of fictional brand domains like `example-bank.com`. Also catches a brand name used inside someone else's domain, like `example-bank.com.login.example.net` |
| Attachments | Name, MIME type, size and SHA-256. Flags executables, disk images (`.iso`), macro-enabled Office files, archives, double extensions like `invoice.pdf.exe`, and files that start with the Windows `MZ` header but have a harmless name |
| Wording | Urgency, credential lures, payment requests, requests for secrecy, generic greetings |

## How scoring works

Each rule has a weight in `phish_triage/scoring.py`. A rule counts once even if it fires several times, so ten bad links do not drown out everything else. Repeats are still listed with `+0`. The total is capped at 100.

| Score | Verdict |
|---|---|
| 0 to 29 | Low |
| 30 to 59 | Medium |
| 60 and up | High |

Some of the heavier weights: executable attachment 35, look-alike sender or link domain 30, link text mismatch 25, DMARC fail 20. Wording rules are lighter (5 to 15) because they cause the most false positives.

## Install

Python 3.11 or newer.

```bash
git clone https://github.com/srlewis000000-cyber/phish-triage.git
cd phish-triage
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

```bash
python -m phish_triage samples/phish_credential_lure.eml            # console summary + reports/ (md and html)
python -m phish_triage samples/phish_bec_gift_cards.eml -f md -o out # only Markdown, into out/
python -m phish_triage samples/phish_link_obfuscation.eml --json     # indicators as JSON
python -m phish_triage samples/phish_invoice_attachment.eml --ai-summary
```

| Option | What it does |
|---|---|
| `-o, --out-dir` | Where reports go (default `reports/`) |
| `-f, --format` | `md`, `html`, `both` (default) or `none` |
| `--json` | Print the extracted indicators as JSON instead of the text summary |
| `--ai-summary` | Add a 3-sentence Claude summary if `ANTHROPIC_API_KEY` is set |

## Demo

```text
$ python -m phish_triage samples/phish_credential_lure.eml
phish_credential_lure.eml: HIGH risk (score 100/100)
  +30  From domain looks fake: 'examp1e-bank.com' uses look-alike characters to imitate 'example-bank.com'
  +30  Look-alike domain, 'examp1e-bank.com.account-verify.example.net' contains 'example-bank' but is registered under 'example.net': hxxp://examp1e-bank[.]com[.]account-verify[.]example[.]net/login
  +25  Link text says example-bank.com but the link goes to examp1e-bank.com.account-verify.example.net: hxxp://examp1e-bank[.]com[.]account-verify[.]example[.]net/login
  +20  Display name 'Example Bank Security' uses the brand example-bank.com but the mail comes from examp1e-bank.com
  +20  DMARC result is 'fail'
  +15  Asks for a login or account details: "unusual sign-in", "verify your account"
  +15  Reply-To goes to example.net, but the mail claims to be from examp1e-bank.com
  +15  SPF result is 'fail'
  +10  Return-Path domain mailer.example.net does not match From domain examp1e-bank.com
  +10  Pressure to act fast: "urgent", "will be suspended", "within 24 hours"
  +5   No authentication result for: DKIM
  +5   Generic greeting instead of a name: "dear customer"
report: reports/phish_credential_lure.md
report: reports/phish_credential_lure.html
```

Full example reports: [examples/phish_credential_lure.md](examples/phish_credential_lure.md) and [examples/phish_invoice_attachment.md](examples/phish_invoice_attachment.md).

Results for all six samples:

| Sample | Type | Verdict | Score |
|---|---|---|---|
| `benign_newsletter.eml` | Marketing newsletter | Low | 0 |
| `benign_it_notice.eml` | Internal IT notice with a PDF | Low | 15 |
| `phish_bec_gift_cards.eml` | CEO gift card scam (BEC) | Medium | 50 |
| `phish_credential_lure.eml` | Fake bank login | High | 100 |
| `phish_invoice_attachment.eml` | `.pdf.exe` and `.docm` invoice | High | 100 |
| `phish_link_obfuscation.eml` | Parcel scam with IP, `@` and punycode links | High | 100 |

The IT notice scores 15 because it says "reset your password". That is a real false positive, and it is why wording rules are weighted low. The BEC sample only reaches Medium because it has no links or attachments and passes SPF, DKIM and DMARC from the attacker's own domain. That is a known weak spot for rule-based tools.

All sample data is made up. Domains are `example.com` / `example.org` / `example.net` or fictional brands, and IPs are from the documentation range `192.0.2.0/24`. The "executable" attachment is a short text string that starts with `MZ`, not a real program.

## Optional AI summary

With `--ai-summary` and `ANTHROPIC_API_KEY` set, the tool sends the extracted indicators to the Claude API (model `claude-sonnet-5-5`) and asks for a 3-sentence summary for the ticket.

- Only the indicators are sent: sender / Reply-To / Return-Path domains, auth results, hop count and origin IP, defanged URLs with their flags, attachment names, types and hashes, and the findings. The body, subject, recipient and raw headers never leave the machine.
- No key means a note in the report (`Skipped: ANTHROPIC_API_KEY is not set.`) and everything else still runs.
- API errors and refusals also turn into a note instead of a crash. The request opts into the API's server-side fallback, so if the model declines, the API can retry on its default fallback model.
- The tests never call the real API. They use a fake client, plus the real SDK pointed at a fake HTTP transport.

## Tests

```bash
python -m pytest
```

There are tests for each detector, the scorer, the reports, the CLI and the AI summary. GitHub Actions runs them on every push for Python 3.11, 3.12 and 3.13 (`.github/workflows/ci.yml`).

## Project layout

```text
phish_triage/
  parser.py       load the .eml, split text / HTML / attachments
  headers.py      sender mismatches, SPF/DKIM/DMARC, Received hops, display names
  urls.py         URL extraction and link checks, defanging
  lookalike.py    edit distance, homoglyphs, punycode, brand list
  attachments.py  hashes, risky extensions, MZ check
  keywords.py     wording rules
  scoring.py      weights and verdict thresholds
  analyzer.py     runs every detector, builds the indicator dict
  report.py       Markdown and HTML reports (escaped and defanged)
  ai_summary.py   optional Claude summary
  cli.py          command-line interface
samples/          six synthetic .eml files
examples/         generated example reports
tests/            pytest suite
```

## Limitations

- The registered domain is just the last two labels, so `mail.example.co.uk` is treated as `co.uk`.
- `Authentication-Results` is trusted as written. In real life you should only trust the header your own mail gateway added.
- Wording rules are English only and easy to dodge.
- Archives, PDFs and images are not opened, so links inside them (or QR codes) are missed.
- The weights are my own judgment, not tuned on real data.

## What I learned

- How MIME is put together: `multipart/alternative` vs `multipart/mixed`, `Content-Disposition`, base64 transfer encoding, and why `policy.default` in the `email` package is nicer to work with than the old API.
- SPF, DKIM and DMARC check different things, and a pass does not mean the email is safe. The BEC sample passes all three.
- `Received` headers are read bottom up. The last one is the oldest hop.
- Punycode and homoglyphs. Levenshtein distance is computed with a two-row dynamic programming table, and it is not enough on its own (`examp1e` is only one edit away, but so are many harmless domains).
- A report about a malicious email is itself attack surface. Everything from the email is HTML-escaped and every URL is defanged so the report can be opened safely.
- Scoring design: keeping all weights in one table made it easy to tune, and counting each rule once stopped one noisy signal from deciding the verdict.
- Building test emails in memory with `EmailMessage`, so each test controls exactly one detail, and mocking an API client so tests never hit the network.

## Roadmap

- Use the Public Suffix List for registered domains.
- A configurable VIP list so display names of executives get flagged (better BEC coverage).
- Pull links out of PDF and Office attachments and peek inside `.zip` files.
- Detect QR codes in image attachments.
- Read Outlook `.msg` files.
- Batch mode for a folder of emails with a CSV summary.
- Tune the weights against a labeled public phishing dataset.

## How it was built

Built with help from AI coding tools.
