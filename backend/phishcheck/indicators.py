"""Header, link and attachment checks. Each returns {rule id: [evidence strings]}."""
import ipaddress
import re
from urllib.parse import urlsplit

from .domains import looks_like, registrable

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly", "rebrand.ly",
              "cutt.ly", "rb.gy", "t.ly", "short.io"}
RISKY_EXTENSIONS = {"exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "hta",
                    "jar", "msi", "lnk", "iso", "img", "docm", "xlsm", "pptm", "html", "htm", "svg"}
ORDINARY_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png"}
MAGIC = {"pdf": b"%PDF", "png": b"\x89PNG", "jpg": b"\xff\xd8", "jpeg": b"\xff\xd8", "zip": b"PK",
         "docx": b"PK", "xlsx": b"PK", "pptx": b"PK"}
DOMAIN_IN_TEXT = re.compile(r"(?:[a-z0-9-]+\.)+[a-z]{2,}", re.IGNORECASE)
NOT_DOMAIN_ENDINGS = {"pdf", "doc", "docx", "xlsx", "png", "jpg", "html", "htm", "zip", "txt"}


def domains_in(text):
    return [d.lower() for d in DOMAIN_IN_TEXT.findall(text) if d.rsplit(".", 1)[-1].lower() not in NOT_DOMAIN_ENDINGS]


def add(found, rule, evidence):
    if evidence not in found.setdefault(rule, []):
        found[rule].append(evidence)


def other_form(host):
    """xn--... shown as letters, or letters shown as xn--..."""
    try:
        return host.encode().decode("idna") if host.isascii() else host.encode("idna").decode()
    except UnicodeError:
        return "not a valid encoding"


def check_headers(email):
    found = {}
    sender = email.domain("From")
    if len(email.all("From")) > 1 or len(email.addresses("From")) > 1:
        add(found, "HDR-04", f"From headers: {email.all('From')}")
    if not sender:
        return found
    for name, _ in email.addresses("From"):
        for domain in domains_in(name):
            if registrable(domain) != registrable(sender):
                add(found, "HDR-01", f'display name "{name}" mentions {domain}, but the sender is {sender}')
    for rule, header in (("HDR-02", "Reply-To"), ("HDR-03", "Return-Path")):
        other = email.domain(header)
        if other and registrable(other) != registrable(sender):
            add(found, rule, f"From domain {sender}, {header} domain {other}")
    for domain in {email.domain("To")} - {""}:
        if looks_like(sender, domain):
            add(found, "URL-04", f"sender domain {sender} looks like the recipient's domain {domain}")
    return found


def check_links(email):
    found = {}
    trusted = {d for d in (email.domain("From"), email.domain("To")) if d}
    for link in email.links:
        try:
            parts = urlsplit(link.url)
            host = (parts.hostname or "").rstrip(".")
        except ValueError:
            continue
        if parts.scheme.lower() not in ("http", "https") or not host:
            continue
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            is_ip = False
        if is_ip:
            add(found, "URL-02", f"link goes to the bare IP address {link.url}")
        if parts.username is not None:
            add(found, "URL-02", f"text before @ hides the real host {host}: {link.url}")
        if not host.isascii() or any(label.startswith("xn--") for label in host.split(".")):
            add(found, "URL-03", f"internationalised domain {host} (other form: {other_form(host)})")
        if registrable(host) in SHORTENERS:
            add(found, "URL-05", f"shortened link {link.url}")
        if not is_ip:
            for domain in trusted:
                if looks_like(host, domain):
                    add(found, "URL-04", f"link domain {host} looks like {domain}")
        shown = domains_in(link.text.split("@")[-1])
        if shown and registrable(shown[0]) != registrable(host):
            add(found, "URL-01", f'text shows "{link.text}" but the link goes to {host}')
    return found


def check_attachments(email):
    found = {}
    for a in email.attachments:
        pieces = a.filename.lower().strip(". ").split(".")
        extension = pieces[-1] if len(pieces) > 1 else ""
        label = f"{a.filename} ({a.content_type}, {a.size} bytes, sha256 {a.sha256[:16]}...)"
        if extension in RISKY_EXTENSIONS:
            add(found, "ATT-01", label)
        if len(pieces) > 2 and extension in RISKY_EXTENSIONS and pieces[-2].strip() in ORDINARY_EXTENSIONS:
            add(found, "ATT-02", f"double extension: {a.filename}")
        if a.head.startswith(b"MZ") and extension not in RISKY_EXTENSIONS:
            add(found, "ATT-02", f"{a.filename} is really a Windows program")
        elif extension in MAGIC and a.size and not a.head.startswith(MAGIC[extension]):
            add(found, "ATT-02", f"{a.filename} does not start like a .{extension} file")
    return found
