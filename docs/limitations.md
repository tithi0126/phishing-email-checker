# Known limitations

- Fraud that is only persuasive text is not detected. Message wording is not analysed.
- Lookalike detection knows only the sender's and recipient's domains, not a list of brands.
- The main-domain guess for indicators uses a short list of two-part endings, not the public suffix list.
- Archive contents, images and QR codes are not inspected.
- SPF and DMARC are recomputed with today's DNS and an IP taken from a header that a sender can forge. Name your receiving server to prefer its results.
- DKIM has not been tested on mail signed by a real provider.
- `pyspf`, used for SPF, has had no release since 2020.
- ARC results are not read, so forwarded mail that only ARC could vouch for may fail.
- The score is a hand-set heuristic, tested only on made-up messages.
- No login: run it only on your own computer.
- Only the first 500 headers, 2,000 characters of each header and 200,000 characters of body text are read, so that
  crafted input cannot stall the checker. A link beyond that is not checked; the result says so for text and headers.
