# Phish triage report: Payment overdue: Invoice #4471

| Field | Value |
|---|---|
| File | samples/phish_invoice_attachment.eml |
| Verdict | High (score 100/100) |
| Subject | Payment overdue: Invoice #4471 |
| From | Accounts Payable &lt;ap@vendor-billing.example.net&gt; |
| Reply-To | - |
| Return-Path | ap@vendor-billing.example.net |
| Authentication | SPF softfail / DKIM none / DMARC none |
| Received hops | 2 (origin 192.0.2.140) |
| SHA-256 of .eml | 9035ae5c89d9973450baf91d18b4b4780fbb453e2a170424d63f579a4d83a8dc |

## Why this score

- **+35** `attachment_executable`: Invoice_4471.pdf.exe: .exe files run code when opened
- **+25** `attachment_double_extension`: Invoice_4471.pdf.exe: double extension .pdf.exe hides the real type
- **+25** `attachment_macro`: Remittance_Advice.docm: .docm is a macro-enabled Office file
- **+15** `payment_request`: Asks to move money: "payment overdue"
- **+15** `spf_fail`: SPF result is 'softfail'
- **+10** `urgency_language`: Pressure to act fast: "immediately"
- **+5** `auth_missing`: No authentication result for: DKIM, DMARC

_Each rule counts once. Repeats are listed with +0. The score is capped at 100._

## URLs (defanged)

None.

## Attachments

| Name | Type | Size | SHA-256 | Flags |
|---|---|---|---|---|
| Invoice_4471.pdf.exe | application/octet-stream | 69 B | `9882594c21d945d4a6e6936b2798af1c444e8aecc4c60ba7000be48e18bffe45` | attachment_executable, attachment_double_extension |
| Remittance_Advice.docm | application/vnd.ms-word.document.macroenabled.12 | 52 B | `7ff60ff84c5fc74b1d5e94c10db9c23e230ac2e04cee4b4f98e6aea14b0b60cf` | attachment_macro |

## Received path (oldest first)

1. from `smtp.vendor-billing.example.net` [192.0.2.140] by `mx.example.org`
2. from `mx.example.org` [192.0.2.10] by `inbox.example.org`
