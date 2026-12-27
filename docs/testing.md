# Test method

> Method. Observed results: [results.md](results.md).

## Unit and API tests (Pytest)

- Parser: encodings, nested MIME, malformed headers, oversized input.
- DKIM: a message signed in the test with a generated key passes; the same message with one byte changed fails.
- SPF and DMARC: recorded DNS answers for pass, fail, softfail, no record, timeout, relaxed and strict alignment.
- Each indicator: one positive and one negative case.
- Safety: analysing a message makes no HTTP request.

## Evaluation dataset

Synthetic messages using reserved domains (`example.com`, `.test`) and documentation IP ranges. Each has a label and the indicators it should raise.

| Group | Examples |
|---|---|
| Legitimate | plain mail, newsletter with tracking links, mailing list that breaks DKIM, different Reply-To for a ticket system |
| Phishing | display-name spoof, Reply-To switch, authentication failures, link mismatch, lookalike domain, risky attachment, several combined |
| Hard cases | convincing text with no technical indicator (expected miss) |

40 messages, built by `scripts/build_samples.py`: 22 for development and 18 held out. The rules and weights were committed before the held-out set was scored.

## Reporting

Confusion matrix, precision and recall at the "medium or higher" and "high" cut-offs, per-indicator hits, and a written list of misses and false alarms.

The same author writes the rules and the synthetic messages, so results are optimistic. The report says so. Real redacted messages, if added, are reported separately.

## Quality and security checks (2026-12-27)

- Hostile messages: six inputs ran for more than 20 s and seven returned a server error. Fixed by limiting field
  lengths, replacing invalid characters and requiring a Python release with a fixed HTML parser. Tests in
  `tests/test_hostile.py`. The evaluation figures did not change.
- Dependencies: `npm audit` found nothing; Python packages checked against OSV. Only the installer `pip` 24.2 has advisories:
  run `.venv/bin/pip install -U pip` after creating the environment.
- Secrets: `gitleaks` 8.30.1 over the whole history found none.
- Layout: the dashboard was checked at 375 px: no sideways scroll, no console errors.
