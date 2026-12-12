# Phish triage report: Urgent: unusual sign-in on your account

| Field | Value |
|---|---|
| File | samples/phish_credential_lure.eml |
| Verdict | High (score 100/100) |
| Subject | Urgent: unusual sign-in on your account |
| From | Example Bank Security &lt;security@examp1e-bank.com&gt; |
| Reply-To | account-review@example.net |
| Return-Path | bounce@mailer.example.net |
| Authentication | SPF fail / DKIM none / DMARC fail |
| Received hops | 2 (origin 192.0.2.77) |
| SHA-256 of .eml | f05e46f3c9af4f9db81c290601d855535751b0a745848a626ae910d6cc5e27a4 |

## Why this score

- **+30** `sender_lookalike`: From domain looks fake: 'examp1e-bank.com' uses look-alike characters to imitate 'example-bank.com'
- **+30** `url_lookalike`: Look-alike domain, 'examp1e-bank.com.account-verify.example.net' contains 'example-bank' but is registered under 'example.net': hxxp://examp1e-bank[.]com[.]account-verify[.]example[.]net/login
- **+25** `url_text_mismatch`: Link text says example-bank.com but the link goes to examp1e-bank.com.account-verify.example.net: hxxp://examp1e-bank[.]com[.]account-verify[.]example[.]net/login
- **+20** `display_name_spoof`: Display name 'Example Bank Security' uses the brand example-bank.com but the mail comes from examp1e-bank.com
- **+20** `dmarc_fail`: DMARC result is 'fail'
- **+15** `credential_lure`: Asks for a login or account details: "unusual sign-in", "verify your account"
- **+15** `reply_to_mismatch`: Reply-To goes to example.net, but the mail claims to be from examp1e-bank.com
- **+15** `spf_fail`: SPF result is 'fail'
- **+10** `return_path_mismatch`: Return-Path domain mailer.example.net does not match From domain examp1e-bank.com
- **+10** `urgency_language`: Pressure to act fast: "urgent", "will be suspended", "within 24 hours"
- **+5** `auth_missing`: No authentication result for: DKIM
- **+5** `generic_greeting`: Generic greeting instead of a name: "dear customer"

_Each rule counts once. Repeats are listed with +0. The score is capped at 100._

## URLs (defanged)

| URL | Link text | Flags |
|---|---|---|
| hxxp://examp1e-bank[.]com[.]account-verify[.]example[.]net/login | hxxps://www[.]example-bank[.]com/login | url_text_mismatch, url_lookalike |
| hxxps://www[.]example-bank[.]com/login | - | - |

## Attachments

None.

## Received path (oldest first)

1. from `mailer.example.net` [192.0.2.77] by `mx.example.org`
2. from `mx.example.org` [192.0.2.10] by `inbox.example.org`
