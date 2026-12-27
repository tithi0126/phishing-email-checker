# Explainable Phishing Email Checker

Analyses raw emails and explains potential phishing indicators with traceable evidence.

> **Status:** initial structure only. Nothing below is implemented or tested yet.

## Planned features

- Paste raw email or upload .eml
- SPF, DKIM and DMARC analysis that separates independently verified results from upstream-reported ones
- Sender, Reply-To, URL, link-mismatch and attachment indicators
- Explainable risk score, history and reports

## Planned technology

Python, FastAPI, SQLite, email and DNS libraries, React, TypeScript

## Directory structure

```text
frontend/
backend/
tests/
test-cases/
sample-emails/
sample-data/
reports/
evidence/
docs/
```

## Setup and usage

Added when there is working code to run.

## Security considerations

Suspicious URLs are never visited and attachments are never executed. Sample emails are synthetic.

## Known limitations

No application code exists yet.

## Licence

[MIT](LICENSE)
