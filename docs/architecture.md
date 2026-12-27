# Architecture

> Describes the implemented system.

```mermaid
flowchart LR
  I[pasted text or .eml] --> P[parser]
  P --> H[header checks]
  P --> AU[SPF / DKIM / DMARC]
  P --> UR[URL and link checks]
  P --> AT[attachment checks]
  DNS[DNS resolver interface:<br>live or recorded] --> AU
  H & AU & UR & AT --> S[scorer: findings] --> DB[(SQLite)] --> API[FastAPI] --> UI[React]
```

Each analyser takes the parsed message and returns a list of findings. None of them opens a URL or an attachment.

## Authentication results

A saved email does not carry everything needed to repeat the receiving server's checks, so every result carries a source label.

| Label | Meaning |
|---|---|
| `verified` | DKIM signature checked cryptographically now, over the raw message bytes |
| `recomputed` | SPF or DMARC evaluated now using a connecting IP taken from a `Received` header |
| `reported` | Read from `Authentication-Results`, added by a server upstream |
| `missing` | No data to check |
| `error` | DNS failure, malformed record or signature |
| `simulated` | DNS answers came from a recorded test fixture |

Limits shown to the user:

- A sender can forge `Authentication-Results` and `Received` headers. `reported` values count only when the user names the receiving server that added them (the authserv-id, RFC 8601).
- DNS records and DKIM keys can change after delivery, so a present-day failure does not prove the check failed at delivery.
- A pass proves control of a domain, not that the sender is honest.
- Pasting text can alter line endings and break a DKIM signature. Upload the `.eml` file for DKIM.

Standards: SPF RFC 7208, DKIM RFC 6376, DMARC RFC 9989 (May 2026, which replaced RFC 7489 and finds the organisational domain by a DNS tree walk instead of a public suffix list), Authentication-Results RFC 8601.

## Indicators

| ID | Indicator |
|---|---|
| HDR-01 | Display name contains an address or domain different from the real sender |
| HDR-02 | Reply-To domain differs from From domain |
| HDR-03 | Return-Path domain differs from From domain (low weight: common with mailing services) |
| HDR-04 | More than one From address |
| AUTH-01 to 03 | DMARC, SPF or DKIM failure |
| URL-01 | Link text shows one domain, the link goes to another |
| URL-02 | IP address as host, or user-info (`@`) in the URL |
| URL-03 | Punycode or mixed-script domain |
| URL-04 | Lookalike of the sender's or recipient's domain (swapped characters, one typo, added word with a hyphen, or another ending) |
| URL-05 | Known URL shortener (destination deliberately not resolved) |
| ATT-01 | Executable, script, macro-enabled or HTML attachment |
| ATT-02 | Double extension, or declared type not matching the file's leading bytes |

## Explainable score

Each finding holds `id`, `title`, `why`, `impact`, `action`, `points` and `evidence`. There is one finding per rule, listing all its evidence, so many similar links cannot inflate the score. Authentication evidence includes the source label.

The score is the sum of points, capped at 100. Bands: low 0-24, medium 25-49, high 50-100. Weights and band limits are in `config/scoring.toml`. The score ranks mail; it is not a probability, and "low" does not mean safe.

A DMARC pass excuses SPF and DKIM failures, because forwarders and mailing lists cause them.

## Database

```sql
analyses(id, created_at, sha256, subject, from_address, score, band, result_json)
```

The raw email is never stored. The stored result does contain the subject, addresses and evidence lines, so the database is local and ignored by Git.

## API

| Method and path | Purpose |
|---|---|
| `GET /api/config` | whether DNS answers are recorded test data |
| `POST /api/analyses` | pasted text or file upload; returns the full result |
| `GET /api/analyses`, `GET /api/analyses/{id}` | history and detail |
| `GET /api/analyses/{id}/report` | Markdown report |
| `DELETE /api/analyses/{id}` | remove a stored analysis |

## Security of the tool itself

The input is hostile by definition.

- Size limit and limits on MIME depth, part count and URL count.
- Email HTML is parsed for links but never rendered. All extracted text is escaped.
- Attachments are hashed and inspected in memory, never written to disk under their own names.
- DNS lookups have timeouts and a query limit (SPF allows at most 10 lookup terms). A lookup tells the domain's owner that someone checked it, so live DNS can be switched off.
- The API binds to `127.0.0.1`, checks `Host` and `Origin`.

## Dependencies

Python 3.12 (`email`, `html.parser`, `sqlite3`), FastAPI, Uvicorn, python-multipart, dnspython, dkimpy, pyspf, Pytest. Frontend: React, TypeScript, Vite, Tailwind CSS.

`pyspf` implements RFC 7208 but its last release was in 2020. It is wrapped behind one module and tested against fixtures so it can be replaced. DMARC evaluation is written in this project.
