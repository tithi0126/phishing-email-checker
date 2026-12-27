"""SPF, DKIM and DMARC. Every result says where it came from.

verified    DKIM signature checked now, cryptographically
recomputed  SPF or DMARC evaluated now from the headers
reported    copied from Authentication-Results, written by another server
simulated   computed from recorded test DNS answers
missing     nothing to check
error       the check could not be completed
"""
import ipaddress
import re
import threading
from dataclasses import asdict, dataclass

import dkim
import spf

from .message import domain_of
from .resolver import DNSFailure

MAX_SIGNATURES = 5
_SPF_LOCK = threading.Lock()  # pyspf has one global DNS hook


@dataclass
class AuthResult:
    method: str  # spf, dkim, dmarc
    result: str  # pass, fail, softfail, neutral, none, temperror, permerror
    source: str
    domain: str = ""
    detail: str = ""

    def as_dict(self):
        return asdict(self)


def tags(record):
    """'v=DMARC1; p=reject' -> {'v': 'DMARC1', 'p': 'reject'}"""
    pairs = (item.split("=", 1) for item in record.split(";") if "=" in item)
    return {key.strip().lower(): value.strip() for key, value in pairs}


# --- reported by an upstream server (RFC 8601) ---

def reported(email, trusted_server=""):
    """Results from Authentication-Results. A sender can forge these headers, so each one records
    whether it carries the name of a server the user said they trust."""
    out = []
    for header in email.all("Authentication-Results"):
        without_comments = re.sub(r"\([^()]*\)", " ", header)
        server, _, rest = without_comments.partition(";")
        server = (server.split() or [""])[0].lower()
        trusted = bool(trusted_server) and server == trusted_server.strip().lower()
        for clause in rest.split(";"):
            match = re.match(r"\s*(spf|dkim|dmarc)\s*=\s*([a-z]+)", clause, re.IGNORECASE)
            if not match:
                continue
            domain = re.search(r"(?:header\.d|header\.from|smtp\.mailfrom)\s*=\s*([^\s;]+)", clause)
            out.append({"result": AuthResult(
                match[1].lower(), match[2].lower(), "reported", domain_of(domain[1]) or domain[1].lower()
                if domain else "", f"written by {server or 'an unnamed server'}"), "trusted": trusted})
    return out


# --- DKIM (RFC 6376) ---

def check_dkim(email, resolver):
    signatures = email.all("DKIM-Signature")
    if not signatures:
        return [AuthResult("dkim", "none", "missing", detail="the message has no DKIM signature")]
    if resolver is None:
        return [AuthResult("dkim", "none", "missing", detail="not checked: DNS lookups are off")]

    failures = []

    def dnsfunc(name, timeout=5):
        try:
            records = resolver.lookup(name.decode(), "TXT")
        except DNSFailure as error:
            failures.append(str(error))
            return None
        return records[0].encode() if records else None

    results = []
    source = "simulated" if resolver.simulated else "verified"
    for index, header in enumerate(signatures[:MAX_SIGNATURES]):
        domain = tags(header).get("d", "").lower()
        failures.clear()
        try:
            ok = dkim.DKIM(email.raw, minkey=1024).verify(index, dnsfunc=dnsfunc)
            result = AuthResult("dkim", "pass" if ok else "fail", source, domain,
                                "signature matches" if ok else "signature does not match the message")
        except dkim.ValidationError as error:  # e.g. the body no longer matches its hash
            result = AuthResult("dkim", "fail", source, domain, str(error).split(" (")[0])
        except Exception as error:  # the library raises many types on hostile input
            result = AuthResult("dkim", "permerror", "error", domain, f"{type(error).__name__}: {error}")
        if failures:
            result = AuthResult("dkim", "temperror", "error", domain, failures[0])
        results.append(result)
    return results


# --- SPF (RFC 7208) ---

def connecting_ip(email, trusted_server=""):
    """(ip, helo) of the machine that handed the message over, taken from a Received header."""
    headers = email.all("Received")
    if trusted_server:
        headers = [h for h in headers if re.search(rf"\bby\s+{re.escape(trusted_server)}\b", h, re.I)]
    for header in headers:  # newest first
        clause = re.split(r"\sby\s", header, maxsplit=1)[0]
        for candidate in re.findall(r"\[(?:IPv6:)?([0-9a-fA-F:.]+)\]", clause):
            try:
                ip = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            private = ip.version == 4 and any(ip in ipaddress.ip_network(n) for n in
                                              ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
            if private or ip.is_loopback or ip.is_link_local or (ip.version == 6 and candidate.lower().startswith("fd")):
                continue  # an internal hop
            helo = re.match(r"\s*from\s+([^\s(]+)", header)
            return str(ip), helo[1] if helo else "unknown"
    return None


def check_spf(email, resolver, trusted_server=""):
    hop = connecting_ip(email, trusted_server)
    if not hop:
        return AuthResult("spf", "none", "missing", detail="no usable sending IP in the Received headers")
    if resolver is None:
        return AuthResult("spf", "none", "missing", detail="not checked: DNS lookups are off")
    ip, helo = hop
    envelope = re.search(r"<?([^<>\s]+@[^<>\s]+?)>?\s*$", email.first("Return-Path"))
    sender = envelope[1] if envelope else f"postmaster@{helo}"

    def lookup(name, qtype, strict=True, timeout=20):
        try:
            answers = resolver.lookup(name, qtype)
        except DNSFailure as error:
            raise spf.TempError(f"DNS {error}") from error
        if qtype == "TXT":
            answers = [(a.encode(),) for a in answers]
        elif qtype == "MX":
            answers = [tuple(a) for a in answers]
        return [((name, qtype), a) for a in answers]

    with _SPF_LOCK:
        original, spf.DNSLookup = spf.DNSLookup, lookup
        try:
            result, explanation = spf.check2(i=ip, s=sender, h=helo)
        except Exception as error:  # hostile sender or record
            result, explanation = "permerror", type(error).__name__
        finally:
            spf.DNSLookup = original
    source = "error" if result in ("temperror", "permerror") else "simulated" if resolver.simulated else "recomputed"
    return AuthResult("spf", result, source, domain_of(sender),
                      f"sending IP {ip} for {sender}: {explanation}")


# --- DMARC (RFC 9989) ---

def policy_record(domain, resolver):
    """The single valid DMARC record published for exactly this domain, or None."""
    records = [tags(r) for r in resolver.lookup(f"_dmarc.{domain}", "TXT")
               if r.replace(" ", "").startswith("v=DMARC1")]
    return records[0] if len(records) == 1 else None


def tree_walk(domain, resolver):
    """[(domain, record)] found walking up the name, at most 8 queries (RFC 9989 section 4.10)."""
    found = []
    labels = domain.lower().strip(".").split(".")
    target = labels
    for step in range(8):
        name = ".".join(target)
        record = policy_record(name, resolver)
        if record:
            found.append((name, record))
            if record.get("psd", "").lower() in ("n", "y"):
                break
        if len(target) == 1:
            break
        target = target[-7:] if step == 0 and len(target) >= 8 else target[1:]
    return found


def organisational_domain(domain, resolver):
    found = tree_walk(domain, resolver)
    for name, record in found:  # longest first
        psd = record.get("psd", "").lower()
        if psd == "n":
            return name
        if psd == "y" and name != domain:
            return ".".join(domain.split(".")[-(name.count(".") + 2):])
    return found[-1][0] if found else domain


def discover_policy(author, resolver):
    """(domain holding the policy, record, applicable policy) or None."""
    record = policy_record(author, resolver)
    holder = author
    if not record:
        found = tree_walk(author, resolver)
        org = organisational_domain(author, resolver)
        by_name = dict(found)
        holder = org if org in by_name else next((n for n, r in found if r.get("psd") == "y"), None)
        if not holder or holder == author:
            return None
        record = by_name[holder]
    policy = record.get("p", "none")
    if holder != author:
        exists = any(resolver.lookup(author, t) for t in ("A", "AAAA", "MX"))
        policy = record.get("sp" if exists else "np", record.get("sp", policy))
    return holder, record, policy.lower()


def aligned(identifier, author, mode, resolver):
    if identifier == author:
        return True
    if mode == "s" or not identifier:
        return False
    return organisational_domain(identifier, resolver) == organisational_domain(author, resolver)


def check_dmarc(email, spf_result, dkim_results, resolver):
    authors = {domain_of(a) for _, a in email.addresses("From")}
    if len(authors) != 1:
        return AuthResult("dmarc", "permerror", "error", detail="From must name exactly one domain")
    author = authors.pop()
    if resolver is None:
        return AuthResult("dmarc", "none", "missing", author, "not checked: DNS lookups are off")
    try:
        found = discover_policy(author, resolver)
        if not found:
            return AuthResult("dmarc", "none", "missing", author, "the domain publishes no DMARC policy")
        holder, record, policy = found
        reasons = []
        for r in [spf_result, *dkim_results]:
            mode = record.get("aspf" if r.method == "spf" else "adkim", "r").lower()
            if r.result == "pass" and aligned(r.domain, author, mode, resolver):
                reasons.append(f"{r.method.upper()} passed for aligned domain {r.domain}")
    except DNSFailure as error:
        return AuthResult("dmarc", "temperror", "error", author, str(error))
    unknown = [r for r in [spf_result, *dkim_results] if r.result == "temperror"]
    if not reasons and unknown:
        return AuthResult("dmarc", "temperror", "error", author, "SPF or DKIM could not be checked")
    if not reasons and spf_result.source == "missing" and all(r.source == "missing" and r.detail.startswith("not") for r in dkim_results):
        return AuthResult("dmarc", "none", "missing", author, "nothing to align: SPF and DKIM were not checked")
    source = "simulated" if resolver.simulated else "recomputed"
    detail = "; ".join(reasons) or "no aligned SPF or DKIM pass"
    return AuthResult("dmarc", "pass" if reasons else "fail", source, author, f"{detail} (policy at {holder}: p={policy})")


def analyse_authentication(email, resolver=None, trusted_server=""):
    spf_result = check_spf(email, resolver, trusted_server)
    dkim_results = check_dkim(email, resolver)
    dmarc_result = check_dmarc(email, spf_result, dkim_results, resolver)
    upstream = reported(email, trusted_server)
    computed = [spf_result, *dkim_results, dmarc_result]

    # What the score uses: a trusted server's verdict from delivery time, else our own check.
    effective = {}
    for method in ("spf", "dkim", "dmarc"):
        ours = [r for r in computed if r.method == method]
        theirs = [u["result"] for u in upstream if u["trusted"] and u["result"].method == method]
        passed = next((r for r in ours + theirs if method == "dkim" and r.result == "pass"), None)
        effective[method] = passed or (theirs or ours)[0]
    return {
        "computed": [r.as_dict() for r in computed],
        "reported": [{**u["result"].as_dict(), "trusted": u["trusted"]} for u in upstream],
        "effective": {m: r.as_dict() for m, r in effective.items()},
    }
