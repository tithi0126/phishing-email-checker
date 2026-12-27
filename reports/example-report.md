# Email analysis 4

Analysed 2026-12-27T11:40:30+00:00. Ruleset 1. SHA-256 of the message: `ebf7ff27b60a7b685363138d3461e63e944e238930064c8fda00df99201249a2`

**Score 100/100 (high).** The score ranks mail; it is not a probability, and low does not mean safe.

## Sender and subject

```text
From: "help@bank-support.test" <alerts@bank.test>
Subject: Hello
```

## Findings

### AUTH-01: DMARC failed (+35)

- Why it matters: The visible From domain was not confirmed by SPF or DKIM.
- Possible impact: The sender may be forged.
- Recommended action: Do not act on it; contact the sender another way.

Evidence:

```text
DMARC fail for bank.test [simulated] no aligned SPF or DKIM pass (policy at bank.test: p=reject)
```

### HDR-01: Display name claims another address (+30)

- Why it matters: Mail apps often show only the display name.
- Possible impact: You may believe the mail is from someone else.
- Recommended action: Read the real address before acting.

Evidence:

```text
display name "help@bank-support.test" mentions bank-support.test, but the sender is bank.test
```

### URL-01: Link text and destination differ (+30)

- Why it matters: The text shows one site and the link opens another.
- Possible impact: You could enter a password on an attacker's site.
- Recommended action: Do not click. Type the known address yourself.

Evidence:

```text
text shows "bank.test/login" but the link goes to 203.0.113.9
```

### URL-02: Link hides where it goes (+30)

- Why it matters: A bare IP or text before @ is rare in genuine mail.
- Possible impact: Credential theft or a malicious download.
- Recommended action: Do not click.

Evidence:

```text
link goes to the bare IP address http://203.0.113.9/l
```

### AUTH-02: SPF failed (+15)

- Why it matters: The sending server is not listed by the envelope domain.
- Possible impact: The mail may not come from that domain. Forwarding can also cause this.
- Recommended action: Check the DMARC result and other findings.

Evidence:

```text
SPF fail for bank.test [simulated] sending IP 203.0.113.80 for alerts@bank.test: SPF fail - not authorized
```

### HDR-02: Replies go to a different domain (+15)

- Why it matters: Your answer would not reach the apparent sender.
- Possible impact: An attacker can continue the conversation privately.
- Recommended action: Check the Reply-To address before replying.

Evidence:

```text
From domain bank.test, Reply-To domain evil.test
```

## Authentication

```text
spf: fail [simulated] bank.test sending IP 203.0.113.80 for alerts@bank.test: SPF fail - not authorized
dkim: none [missing]  the message has no DKIM signature
dmarc: fail [simulated] bank.test no aligned SPF or DKIM pass (policy at bank.test: p=reject)
```
