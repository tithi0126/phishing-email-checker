# Setup

Needs Python 3.14 (tested on 3.14.3) and Node.js. Older releases such as 3.12.7 have a slow HTML parser that lets one crafted email freeze the checker.

```bash
python3.14 -m venv .venv
.venv/bin/pip install -r requirements.txt
cd frontend && npm install && npm run build && cd ..
.venv/bin/python -m pytest
```

## Run

Demo mode, using the sample messages with recorded DNS answers (results are labelled simulated):

```bash
PYTHONPATH=backend .venv/bin/python -m phishcheck serve --recorded-dns sample-data/dns.json
```

For your own mail, leave out `--recorded-dns` and tick the DNS box when you want live checks. Open
http://127.0.0.1:8200. To get a message's source in Gmail, use "Show original" then "Download original".

## Command line

```bash
PYTHONPATH=backend .venv/bin/python -m phishcheck analyse sample-emails/dev/phish-combined.eml --recorded-dns sample-data/dns.json
```

```bash
PYTHONPATH=backend .venv/bin/python -m phishcheck evaluate
```

`scripts/build_samples.py` rebuilds the samples with a new throwaway DKIM key.

History is kept in `phishcheck.db`. It holds subjects and addresses, so do not share it.
