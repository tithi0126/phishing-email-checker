# Evaluation on synthetic messages

All messages and DNS answers are made up and were written by the same author as the rules,
so these figures are optimistic and say nothing about real mail.

## dev (22 messages)

| Flag when | TP | FP | FN | TN | Precision | Recall |
|---|---|---|---|---|---|---|
| medium or higher | 12 | 2 | 1 | 7 | 0.857 | 0.923 |
| high | 4 | 1 | 9 | 8 | 0.8 | 0.308 |

| Message | Label | Score | Band | Indicators | Outcome at medium |
|---|---|---|---|---|---|
| dev/legit-plain.eml | legitimate | 0 | low | - | correct |
| dev/legit-newsletter.eml | legitimate | 0 | low | - | correct |
| dev/legit-invoice-pdf.eml | legitimate | 0 | low | - | correct |
| dev/legit-no-auth-records.eml | legitimate | 0 | low | - | correct |
| dev/legit-ticket-reply-to.eml | legitimate | 15 | low | HDR-02 | correct |
| dev/legit-mailing-service.eml | legitimate | 5 | low | HDR-03 | correct |
| dev/legit-forwarded.eml | legitimate | 0 | low | - | correct |
| dev/legit-mailing-list.eml | legitimate | 50 | high | AUTH-01, AUTH-03, HDR-03 | false alarm |
| dev/legit-html-report.eml | legitimate | 35 | medium | ATT-01 | false alarm |
| dev/phish-display-name.eml | phishing | 30 | medium | HDR-01 | correct |
| dev/phish-spoofed-bank.eml | phishing | 50 | high | AUTH-01, AUTH-02 | correct |
| dev/phish-reply-to-spoofed.eml | phishing | 65 | high | AUTH-01, AUTH-02, HDR-02 | correct |
| dev/phish-link-mismatch.eml | phishing | 30 | medium | URL-01 | correct |
| dev/phish-ip-link.eml | phishing | 30 | medium | URL-02 | correct |
| dev/phish-userinfo-link.eml | phishing | 30 | medium | URL-02 | correct |
| dev/phish-punycode.eml | phishing | 25 | medium | URL-03 | correct |
| dev/phish-lookalike-sender.eml | phishing | 35 | medium | URL-04 | correct |
| dev/phish-shortener-display.eml | phishing | 40 | medium | HDR-01, URL-05 | correct |
| dev/phish-macro.eml | phishing | 35 | medium | ATT-01 | correct |
| dev/phish-double-extension.eml | phishing | 65 | high | ATT-01, ATT-02 | correct |
| dev/phish-combined.eml | phishing | 100 | high | AUTH-01, AUTH-02, HDR-01, HDR-02, URL-01, URL-02 | correct |
| dev/hard-plain-fraud.eml | phishing | 0 | low | - | missed |

## heldout (18 messages)

| Flag when | TP | FP | FN | TN | Precision | Recall |
|---|---|---|---|---|---|---|
| medium or higher | 5 | 3 | 5 | 5 | 0.625 | 0.5 |
| high | 2 | 0 | 8 | 8 | 1.0 | 0.2 |

| Message | Label | Score | Band | Indicators | Outcome at medium |
|---|---|---|---|---|---|
| heldout/h-legit-colleague.eml | legitimate | 0 | low | - | correct |
| heldout/h-legit-bank-statement.eml | legitimate | 0 | low | - | correct |
| heldout/h-legit-two-pdfs.eml | legitimate | 0 | low | - | correct |
| heldout/h-legit-click-tracking.eml | legitimate | 30 | medium | URL-01 | false alarm |
| heldout/h-legit-short-link.eml | legitimate | 10 | low | URL-05 | correct |
| heldout/h-legit-intranet-ip.eml | legitimate | 30 | medium | URL-02 | false alarm |
| heldout/h-legit-recruiter.eml | legitimate | 15 | low | HDR-02 | correct |
| heldout/h-legit-subdomain.eml | legitimate | 35 | medium | AUTH-01 | false alarm |
| heldout/h-phish-spoof-shop.eml | phishing | 50 | high | AUTH-01, AUTH-02 | correct |
| heldout/h-phish-plain-link.eml | phishing | 0 | low | - | missed |
| heldout/h-phish-added-word.eml | phishing | 0 | low | - | missed |
| heldout/h-phish-recipient-lookalike.eml | phishing | 35 | medium | URL-04 | correct |
| heldout/h-phish-mismatch-svg.eml | phishing | 35 | medium | ATT-01 | correct |
| heldout/h-phish-zip.eml | phishing | 0 | low | - | missed |
| heldout/h-phish-disguised.eml | phishing | 30 | medium | ATT-02 | correct |
| heldout/h-phish-reply-only.eml | phishing | 15 | low | HDR-02 | missed |
| heldout/h-phish-hosted-form.eml | phishing | 0 | low | - | missed |
| heldout/h-phish-display-link.eml | phishing | 60 | high | HDR-01, URL-02 | correct |
