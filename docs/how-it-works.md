# How it works

Follow one message through the code in this order.

| Step | File (`backend/phishcheck/`) | What it does |
|---|---|---|
| 1 | `message.py` | `parse()` reads headers, links and attachments, with size and count limits |
| 2 | `auth.py` | SPF, DKIM, DMARC, and results reported by the receiving server |
| 3 | `indicators.py` | header, link and attachment rules |
| 4 | `analyse.py` | joins everything, adds explanations and points |
| 5 | `store.py`, `report.py`, `api.py` | history, Markdown report, local web API |

`domains.py` holds the lookalike test and `resolver.py` the two DNS sources (live and recorded).

## The ideas to be able to explain

- **SPF** asks: is this server's IP allowed to send for the envelope domain? Forwarding breaks it.
- **DKIM** asks: does the signature still match the signed headers and body? The public key is in DNS.
- **DMARC** asks: did SPF or DKIM pass for a domain that matches the From address the reader sees? Passing SPF for some other domain is not enough.
- **Tree walk:** to find a company's main domain, DMARC looks for `_dmarc` records while removing labels from the left (`tree_walk()` in `auth.py`).
- **Why results have a source:** a saved email can only be partly rechecked. The IP comes from a `Received` header and `Authentication-Results` can be forged, so the tool says where each answer came from.
- **Why the raw bytes matter:** DKIM signs exact bytes, so the parser keeps the original for verification.

## Safety choices

The tool never opens a link or runs an attachment (`tests/test_checks.py` blocks the network and runs an analysis). Email HTML is read for links but never displayed. The API accepts only local host names and refuses requests from other web pages.
