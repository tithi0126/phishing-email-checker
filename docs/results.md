# Results

2026-12-27. 36 automated tests pass. The detection figures come from 40 made-up messages with recorded
DNS answers, written by the same author as the rules. They say nothing about accuracy on real mail.
Full table: [`reports/evaluation.md`](../reports/evaluation.md).

| Set | Flag when | TP | FP | FN | TN | Precision | Recall |
|---|---|---|---|---|---|---|---|
| Development (22) | medium or higher | 12 | 2 | 1 | 7 | 0.86 | 0.92 |
| **Held out (18)** | **medium or higher** | **5** | **3** | **5** | **5** | **0.63** | **0.50** |
| Held out (18) | high | 2 | 0 | 8 | 8 | 1.00 | 0.20 |

The held-out figures are the honest ones: half of the phishing messages were not flagged.

## Missed phishing (held out)

| Message | Why |
|---|---|
| Plain "click here" link to the sender's own domain | Nothing technical is wrong with it |
| `bankpayments.test` imitating `bank.test` | A word added without a hyphen is not treated as a lookalike, and there is no list of known brands |
| ZIP attachment | Archives are not opened |
| Display name "CFO" with a Reply-To switch | Reply-To alone scores 15, below medium |
| Link to a form on a hosting service | A legitimate host; only the content is wrong |

## False alarms (held out)

| Message | Why |
|---|---|
| Marketing mail with a click-tracking link showing the shop's domain | Looks exactly like a link mismatch |
| IT notice with an internal IP address link | Private IPs are treated like public ones |
| Mail from a subdomain with no SPF or DKIM of its own | It really does fail DMARC |

Possible changes (not made, because they would be tuned to the held-out set): score private-network
IPs lower, raise Reply-To when the display name claims a role, and list archive attachments.

## Development set

Two false alarms (a mailing list that breaks DKIM, and an HTML attachment from a genuine sender) and
one miss (a gift-card request with no technical sign). One fault was found and fixed during
development: a changed message body was reported as a DKIM error instead of a fail. The sample domains
were also changed, because the first set made every company look like an imitation of the recipient.

## Checked with real DNS

SPF and DMARC lookups were run once against `example.com`. DKIM has only been verified on messages
signed by the sample script, not on mail from a real provider.

![One analysis](screenshots/analysis.png)
