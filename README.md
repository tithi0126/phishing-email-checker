# Explainable Phishing Email Checker

Analyses raw emails and explains potential phishing indicators with traceable evidence.

> **Status:** working. On 18 held-out made-up messages it flagged 5 of 10 phishing messages with 3 false
> alarms ([results and failure cases](docs/results.md)). Not measured on real mail.

## Features

- Paste a message or upload an `.eml` file
- SPF, DKIM and DMARC, each labelled verified, recomputed, reported, missing, error or simulated
- Header, link, lookalike-domain and attachment indicators, each with evidence and advice
- Score, history and Markdown report

![One analysis](docs/screenshots/analysis.png)

## Technology

Python, FastAPI, SQLite, dkimpy, pyspf, dnspython, React, TypeScript, Tailwind CSS

## Setup

See [docs/setup.md](docs/setup.md). How the code works: [docs/how-it-works.md](docs/how-it-works.md).

## Security considerations

Links are never visited and attachments never run. The tool listens on 127.0.0.1 only. Sample emails are synthetic.

## Known limitations

See [docs/limitations.md](docs/limitations.md).

## Licence

[MIT](LICENSE)
