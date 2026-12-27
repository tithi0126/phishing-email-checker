#!/usr/bin/env python3
"""Write the synthetic email dataset. Only reserved domains (.test, .example) and documentation IP ranges are used.
The recipient works at kitelabs.test.

Outputs sample-emails/{dev,heldout}/*.eml, sample-data/dns.json and sample-data/labels.json.
The DKIM key is made for this run, used to sign, and thrown away.
"""
import base64
import json
import shutil
import subprocess
import tempfile
from email.message import EmailMessage
from email.policy import SMTP
from pathlib import Path

import dkim

ROOT = Path(__file__).resolve().parents[1]
RECIPIENT = "priya@kitelabs.test"
SIGNED = ("acme.test", "shop.test", "evil.test", "kite1abs.test", "lists.test",
          "bank.test", "kitelabs.example", "helpdesk.test")
# domain: (sending IP, DMARC policy)
DOMAINS = {
    "acme.test": ("192.0.2.10", "reject"), "bank.test": ("192.0.2.20", "reject"),
    "shop.test": ("192.0.2.30", "quarantine"), "helpdesk.test": ("192.0.2.40", "none"),
    "mailer.test": ("192.0.2.50", None), "lists.test": ("192.0.2.60", None),
    "author.test": ("192.0.2.70", "none"), "smallbiz.test": ("192.0.2.80", None),
    "evil.test": ("203.0.113.9", "none"), "kite1abs.test": ("203.0.113.10", "none"),
    "kitelabs.example": ("203.0.113.11", "reject"),
}


def make_key(folder):
    private = Path(folder) / "k.pem"
    subprocess.run(["openssl", "genrsa", "-out", private, "2048"], check=True, capture_output=True)
    public = subprocess.run(["openssl", "rsa", "-in", private, "-pubout", "-outform", "DER"],
                            check=True, capture_output=True).stdout
    return private.read_bytes(), base64.b64encode(public).decode()


def dns_records(public_key):
    records = {}
    for domain, (ip, policy) in DOMAINS.items():
        records[f"{domain} TXT"] = [f"v=spf1 ip4:{ip} -all"]
        records[f"{domain} A"] = [ip]
        if policy:
            records[f"_dmarc.{domain} TXT"] = [f"v=DMARC1; p={policy}"]
        if domain in SIGNED:
            records[f"s1._domainkey.{domain} TXT"] = [f"v=DKIM1; k=rsa; p={public_key}"]
    return records


def build(key, *, sender, subject="Hello", text="Please see below.", html=None, name="", ip=None, envelope=None,
          sign=None, reply_to=None, attach=(), tamper=False, extra=()):
    domain = sender.split("@")[1]
    envelope = envelope or sender
    env_domain = envelope.split("@")[1]
    ip = ip or DOMAINS.get(env_domain, ("198.51.100.99",))[0]
    msg = EmailMessage()
    msg["From"] = f'"{name}" <{sender}>' if name else sender
    msg["To"] = RECIPIENT
    msg["Subject"] = subject
    msg["Date"] = "Mon, 07 Dec 2026 09:00:00 +0000"
    msg["Message-ID"] = f"<{abs(hash((sender, subject))) % 10**10}@{domain}>"
    if reply_to:
        msg["Reply-To"] = reply_to
    for header, value in extra:
        msg[header] = value
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
    for filename, maintype, subtype, data in attach:
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=filename)
    body = msg.as_bytes(policy=SMTP)
    if sign:
        body = dkim.sign(body, b"s1", sign.encode(), key,
                         include_headers=[b"from", b"to", b"subject", b"date"]) + body
    if tamper:
        body = body.replace(b"Please see below.", b"Please see below. [list footer added]")
    trace = (f"Return-Path: <{envelope}>\r\n"
             f"Received: from mta.{env_domain} (mta.{env_domain} [{ip}]) by mx.kitelabs.test with ESMTPS; "
             "Mon, 07 Dec 2026 09:00:02 +0000\r\n").encode()
    return trace + body


def link(url, text):
    return f'<p>Hello,</p><p><a href="{url}">{text}</a></p>'


PDF = ("invoice.pdf", "application", "pdf", b"%PDF-1.7\nsynthetic\n")
FAKE_PROGRAM = b"MZ synthetic, not a real program"

# name: (label, group, expected indicators, build arguments)
DEV = {
    "legit-plain": ("legitimate", "normal", [], dict(sender="ravi@acme.test", sign="acme.test")),
    "legit-newsletter": ("legitimate", "normal", [], dict(sender="news@shop.test", sign="shop.test", html=link("https://click.shop.test/c?id=81", "Read more"))),
    "legit-invoice-pdf": ("legitimate", "normal", [], dict(sender="billing@acme.test", sign="acme.test", attach=[PDF])),
    "legit-no-auth-records": ("legitimate", "normal", [], dict(sender="owner@smallbiz.test", subject="Your order")),
    "legit-ticket-reply-to": ("legitimate", "false-positive check", ["HDR-02"], dict(sender="support@helpdesk.test", sign="helpdesk.test", reply_to="ticket-42@tickets.test")),
    "legit-mailing-service": ("legitimate", "false-positive check", ["HDR-03"], dict(sender="hr@acme.test", sign="acme.test", envelope="bounce@mailer.test")),
    "legit-forwarded": ("legitimate", "false-positive check", [], dict(sender="ravi@acme.test", sign="acme.test", ip="198.51.100.7")),
    "legit-mailing-list": ("legitimate", "false-positive check", ["AUTH-01", "AUTH-03", "HDR-03"], dict(sender="dev@author.test", sign="lists.test", envelope="list@lists.test", tamper=True)),
    "legit-html-report": ("legitimate", "false-positive check", ["ATT-01"], dict(sender="reports@acme.test", sign="acme.test", attach=[("summary.html", "text", "html", b"<h1>Weekly summary</h1>")])),
    "phish-display-name": ("phishing", "sender mismatch", ["HDR-01"], dict(sender="notice@evil.test", sign="evil.test", name="alerts@bank.test", subject="Account notice")),
    "phish-spoofed-bank": ("phishing", "authentication failure", ["AUTH-01", "AUTH-02"], dict(sender="alerts@bank.test", ip="203.0.113.77", subject="Verify now")),
    "phish-reply-to-spoofed": ("phishing", "reply-to mismatch", ["AUTH-01", "AUTH-02", "HDR-02"], dict(sender="ceo@acme.test", ip="203.0.113.78", reply_to="ceo.acme@evil.test", subject="Urgent transfer")),
    "phish-link-mismatch": ("phishing", "link mismatch", ["URL-01"], dict(sender="it@evil.test", sign="evil.test", html=link("https://login.evil.test/reset", "https://portal.acme.test"))),
    "phish-ip-link": ("phishing", "suspicious URL", ["URL-02"], dict(sender="it@evil.test", sign="evil.test", text="Reset here: http://203.0.113.9/reset")),
    "phish-userinfo-link": ("phishing", "suspicious URL", ["URL-02"], dict(sender="it@evil.test", text="Sign in: https://bank.test@evil.test/login")),
    "phish-punycode": ("phishing", "suspicious URL", ["URL-03"], dict(sender="it@evil.test", sign="evil.test", text="See https://xn--exmple-cua.test/doc")),
    "phish-lookalike-sender": ("phishing", "lookalike domain", ["URL-04"], dict(sender="security@kite1abs.test", sign="kite1abs.test", subject="Password expiry", text="Visit https://kite1abs.test/renew")),
    "phish-shortener-display": ("phishing", "multiple indicators", ["HDR-01", "URL-05"], dict(sender="x@evil.test", name="shop.test Support", text="Track: https://bit.ly/3abcde")),
    "phish-macro": ("phishing", "attachment", ["ATT-01"], dict(sender="accounts@evil.test", sign="evil.test", attach=[("statement.docm", "application", "octet-stream", b"PK synthetic")])),
    "phish-double-extension": ("phishing", "attachment", ["ATT-01", "ATT-02"], dict(sender="accounts@evil.test", attach=[("invoice.pdf.exe", "application", "octet-stream", FAKE_PROGRAM)])),
    "phish-combined": ("phishing", "multiple indicators", ["AUTH-01", "AUTH-02", "HDR-01", "HDR-02", "URL-01", "URL-02"], dict(sender="alerts@bank.test", name="help@bank-support.test", ip="203.0.113.80", reply_to="help@evil.test", html=link("http://203.0.113.9/l", "bank.test/login"))),
    "hard-plain-fraud": ("phishing", "hard case", [], dict(sender="director@evil.test", sign="evil.test", subject="Are you at your desk?", text="I need gift cards bought today. Keep this between us.")),
}

HELDOUT = {
    "h-legit-colleague": ("legitimate", "normal", [], dict(sender="meera@acme.test", sign="acme.test", subject="Lunch")),
    "h-legit-bank-statement": ("legitimate", "normal", [], dict(sender="statements@bank.test", sign="bank.test", html=link("https://www.bank.test/statements", "bank.test"))),
    "h-legit-two-pdfs": ("legitimate", "normal", [], dict(sender="legal@acme.test", sign="acme.test", attach=[PDF, ("terms.v2.pdf", "application", "pdf", b"%PDF-1.4")])),
    "h-legit-click-tracking": ("legitimate", "false-positive check", [], dict(sender="deals@shop.test", sign="shop.test", html=link("https://track.mailer.test/c/991", "shop.test/sale"))),
    "h-legit-short-link": ("legitimate", "false-positive check", [], dict(sender="events@acme.test", sign="acme.test", text="RSVP: https://bit.ly/acme-offsite")),
    "h-legit-intranet-ip": ("legitimate", "false-positive check", [], dict(sender="it@acme.test", sign="acme.test", text="The printer page is http://192.168.1.20/status")),
    "h-legit-recruiter": ("legitimate", "false-positive check", [], dict(sender="talent@shop.test", sign="shop.test", reply_to="jobs@acme.test")),
    "h-legit-subdomain": ("legitimate", "normal", [], dict(sender="noreply@news.shop.test", html=link("https://shop.test/account", "Your account"))),
    "h-phish-spoof-shop": ("phishing", "authentication failure", [], dict(sender="orders@shop.test", ip="203.0.113.90", subject="Refund")),
    "h-phish-plain-link": ("phishing", "suspicious URL", [], dict(sender="it@evil.test", sign="evil.test", html=link("https://evil.test/o365", "Click here to keep your mailbox"))),
    "h-phish-added-word": ("phishing", "lookalike domain", [], dict(sender="billing@bankpayments.test", subject="Invoice overdue", text="Pay at https://bankpayments.test/pay")),
    "h-phish-recipient-lookalike": ("phishing", "lookalike domain", [], dict(sender="it-desk@kitelabs.example", sign="kitelabs.example", subject="Mailbox full", text="Upgrade: https://kitelabs.example/upgrade")),
    "h-phish-mismatch-svg": ("phishing", "attachment", [], dict(sender="fax@evil.test", attach=[("fax.svg", "image", "svg+xml", b"<svg/>")])),
    "h-phish-zip": ("phishing", "attachment", [], dict(sender="hr@evil.test", sign="evil.test", attach=[("payroll.zip", "application", "zip", b"PK\x03\x04 synthetic")])),
    "h-phish-disguised": ("phishing", "attachment", [], dict(sender="accounts@evil.test", attach=[("invoice.pdf", "application", "pdf", FAKE_PROGRAM)])),
    "h-phish-reply-only": ("phishing", "reply-to mismatch", [], dict(sender="cfo@evil.test", sign="evil.test", name="CFO", reply_to="cfo@evil2.test", subject="Payment today")),
    "h-phish-hosted-form": ("phishing", "hard case", [], dict(sender="share@smallbiz.test", subject="A document was shared", text="Open https://forms.test/d/abc123")),
    "h-phish-display-link": ("phishing", "multiple indicators", [], dict(sender="no-reply@evil.test", name="Bank.test Security", html=link("http://203.0.113.9/v", "Verify identity"))),
}


def main():
    with tempfile.TemporaryDirectory() as folder:
        key, public = make_key(folder)
    labels = {}
    for split, cases in (("dev", DEV), ("heldout", HELDOUT)):
        out = ROOT / "sample-emails" / split
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True)
        for name, (label, group, expected, args) in cases.items():
            (out / f"{name}.eml").write_bytes(build(key, **args))
            labels[f"{split}/{name}.eml"] = {"label": label, "group": group,
                                             **({"expected": expected} if split == "dev" else {})}
    (ROOT / "sample-data").mkdir(exist_ok=True)
    (ROOT / "sample-data" / "dns.json").write_text(json.dumps(dns_records(public), indent=1) + "\n")
    (ROOT / "sample-data" / "labels.json").write_text(
        json.dumps({"trusted_server": "", "messages": labels}, indent=1) + "\n")
    print(f"{len(DEV)} development and {len(HELDOUT)} held-out messages")


if __name__ == "__main__":
    main()
