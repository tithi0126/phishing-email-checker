"""Run every check and turn the results into explained, scored findings."""
import tomllib
from pathlib import Path

from .auth import analyse_authentication
from .indicators import check_attachments, check_headers, check_links
from .message import parse

RULESET_VERSION = "1"
CONFIG = Path(__file__).resolve().parents[2] / "config" / "scoring.toml"

# id: (title, why it matters, possible impact, recommended action)
CATALOGUE = {
    "HDR-01": ("Display name claims another address", "Mail apps often show only the display name.",
               "You may believe the mail is from someone else.", "Read the real address before acting."),
    "HDR-02": ("Replies go to a different domain", "Your answer would not reach the apparent sender.",
               "An attacker can continue the conversation privately.", "Check the Reply-To address before replying."),
    "HDR-03": ("Envelope sender uses a different domain", "Common with mailing services, but also with spoofing.",
               "Weak sign on its own.", "Weigh it together with the other findings."),
    "HDR-04": ("More than one From address", "Programs disagree about which one to show.",
               "Checks may apply to one address while you see another.", "Do not trust the message."),
    "AUTH-01": ("DMARC failed", "The visible From domain was not confirmed by SPF or DKIM.",
                "The sender may be forged.", "Do not act on it; contact the sender another way."),
    "AUTH-02": ("SPF failed", "The sending server is not listed by the envelope domain.",
                "The mail may not come from that domain. Forwarding can also cause this.", "Check the DMARC result and other findings."),
    "AUTH-03": ("DKIM failed", "The signature does not match the message.",
                "The message was changed or forged. Mailing lists can also cause this.", "Check the DMARC result and other findings."),
    "URL-01": ("Link text and destination differ", "The text shows one site and the link opens another.",
               "You could enter a password on an attacker's site.", "Do not click. Type the known address yourself."),
    "URL-02": ("Link hides where it goes", "A bare IP or text before @ is rare in genuine mail.",
               "Credential theft or a malicious download.", "Do not click."),
    "URL-03": ("Internationalised domain in a link", "Letters from other alphabets can imitate familiar names.",
               "A look-alike site may collect credentials.", "Compare the ASCII form with the real domain."),
    "URL-04": ("Look-alike domain", "The domain is very close to one you expect.",
               "You could trust an attacker's site or address.", "Compare the spelling letter by letter."),
    "URL-05": ("Shortened link", "The real destination is hidden. It is deliberately not opened here.",
               "Unknown destination.", "Ask the sender for the full address."),
    "ATT-01": ("Attachment type that can run code", "Scripts, programs, macros and HTML files can act when opened.",
               "Malware or a fake login page.", "Do not open it."),
    "ATT-02": ("Attachment is not what it claims", "The name or type disguises the content.",
               "You may run a program thinking it is a document.", "Do not open it."),
}


def load_config(path=CONFIG):
    with open(path, "rb") as handle:
        return tomllib.load(handle)


def auth_findings(effective):
    """Failures only. A DMARC pass excuses SPF or DKIM failures (forwarders and mailing lists)."""
    found = {}

    def note(rule, r):
        found[rule] = [f"{r['method'].upper()} {r['result']} for {r['domain'] or 'unknown domain'} [{r['source']}] {r['detail']}"]

    if effective["dmarc"]["result"] == "fail":
        note("AUTH-01", effective["dmarc"])
    if effective["dmarc"]["result"] != "pass":
        if effective["spf"]["result"] in ("fail", "softfail"):
            note("AUTH-02", effective["spf"])
        if effective["dkim"]["result"] == "fail":
            note("AUTH-03", effective["dkim"])
    return found


def analyse(raw: bytes, resolver=None, trusted_server="", config=None) -> dict:
    config = config or load_config()
    email = parse(raw)
    authentication = analyse_authentication(email, resolver, trusted_server)
    found = {}
    for part in (check_headers(email), auth_findings(authentication["effective"]),
                 check_links(email), check_attachments(email)):
        for rule, evidence in part.items():
            found.setdefault(rule, []).extend(evidence)

    findings = []
    for rule, evidence in found.items():
        soft = rule == "AUTH-02" and authentication["effective"]["spf"]["result"] == "softfail"
        title, why, impact, action = CATALOGUE[rule]
        findings.append({"id": rule, "title": title, "why": why, "impact": impact, "action": action,
                         "points": config["points"]["AUTH-02-soft" if soft else rule],
                         "evidence": evidence[:10]})
    findings.sort(key=lambda f: (-f["points"], f["id"]))
    score = min(100, sum(f["points"] for f in findings))
    bands = config["bands"]
    return {
        "subject": email.first("Subject"),
        "from": email.first("From"),
        "score": score,
        "band": "high" if score >= bands["high"] else "medium" if score >= bands["medium"] else "low",
        "findings": findings,
        "authentication": authentication,
        "links": [{"url": l.url, "text": l.text} for l in email.links],
        "attachments": [{"filename": a.filename, "type": a.content_type, "size": a.size, "sha256": a.sha256}
                        for a in email.attachments],
        "notes": email.notes,
        "ruleset_version": RULESET_VERSION,
    }
