"""SPF, DKIM, DMARC and reported results, against recorded DNS answers."""
import importlib.util
from pathlib import Path

import pytest

from phishcheck.auth import (analyse_authentication, check_dkim, check_spf, connecting_ip, discover_policy,
                             organisational_domain, reported, tree_walk)
from phishcheck.message import parse
from phishcheck.resolver import RecordedDNS

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "build_samples.py"
spec = importlib.util.spec_from_file_location("build_samples", SCRIPT)
samples = importlib.util.module_from_spec(spec)
spec.loader.exec_module(samples)


@pytest.fixture(scope="module")
def signed(tmp_path_factory):
    key, public = samples.make_key(tmp_path_factory.mktemp("key"))
    raw = samples.build(key, sender="ravi@acme.test", sign="acme.test")
    return raw, RecordedDNS(samples.dns_records(public))


def test_dkim_passes_then_fails_when_one_byte_changes(signed):
    raw, dns = signed
    assert check_dkim(parse(raw), dns)[0].result == "pass"
    changed = raw.replace(b"Please see below.", b"Please see below!")
    assert check_dkim(parse(changed), dns)[0].result == "fail"
    subject = raw.replace(b"Subject: Hello", b"Subject: Hellp")
    assert check_dkim(parse(subject), dns)[0].result == "fail"


def test_dkim_missing_key_and_dns_failure(signed):
    raw, dns = signed
    name = "s1._domainkey.acme.test TXT"
    broken = RecordedDNS({**dns.records, name.lower(): "FAIL"})
    assert check_dkim(parse(raw), broken)[0].result == "temperror"
    assert check_dkim(parse(raw), None)[0].source == "missing"


def message(ip="192.0.2.10", sender="a@acme.test", extra=""):
    return parse(f"Return-Path: <{sender}>\n{extra}Received: from mta.test (mta.test [{ip}]) by mx.kitelabs.test;\n"
                 f"From: {sender}\n\nhi".encode())


@pytest.mark.parametrize("record,expected", [
    ("v=spf1 ip4:192.0.2.10 -all", "pass"), ("v=spf1 ip4:192.0.2.99 -all", "fail"),
    ("v=spf1 ip4:192.0.2.99 ~all", "softfail"), ("v=spf1 ?all", "neutral"), (None, "none")])
def test_spf_results(record, expected):
    dns = RecordedDNS({"acme.test TXT": [record]} if record else {})
    assert check_spf(message(), dns).result == expected


def test_spf_timeout_is_an_error_not_a_fail():
    result = check_spf(message(), RecordedDNS({"acme.test TXT": "FAIL"}))
    assert (result.result, result.source) == ("temperror", "error")


def test_internal_hops_are_skipped_and_trusted_server_selects_the_header():
    email = message(extra="Received: from in.local (in.local [10.0.0.5]) by store.kitelabs.test;\n")
    assert connecting_ip(email)[0] == "192.0.2.10"
    forged = message(extra="Received: from x (x [198.51.100.1]) by elsewhere.test;\n")
    assert connecting_ip(forged)[0] == "198.51.100.1"
    assert connecting_ip(forged, "mx.kitelabs.test")[0] == "192.0.2.10"


def dmarc(records):
    return RecordedDNS({f"_dmarc.{d} TXT": [r] for d, r in records.items()})


def test_tree_walk_finds_the_organisational_domain():
    dns = dmarc({"acme.test": "v=DMARC1; p=reject"})
    assert organisational_domain("a.mail.acme.test", dns) == "acme.test"
    assert discover_policy("a.mail.acme.test", dns)[0] == "acme.test"
    assert discover_policy("other.test", dns) is None


def test_tree_walk_respects_psd_tags():
    assert organisational_domain("a.mail.acme.test", dmarc(
        {"mail.acme.test": "v=DMARC1; p=none; psd=n", "acme.test": "v=DMARC1; p=none"})) == "mail.acme.test"
    assert organisational_domain("mail.acme.test", dmarc({"test": "v=DMARC1; p=none; psd=y"})) == "acme.test"


def test_tree_walk_is_limited_to_eight_queries():
    class Counting(RecordedDNS):
        queries = 0

        def lookup(self, name, rtype):
            Counting.queries += 1
            return []

    tree_walk("a.b.c.d.e.f.g.h.i.j.mail.example.com", Counting({}))
    assert Counting.queries == 8


def test_subdomain_policy_tags():
    dns = dmarc({"acme.test": "v=DMARC1; p=reject; sp=quarantine; np=none"})
    assert discover_policy("gone.acme.test", dns)[2] == "none"
    dns.records["real.acme.test a"] = ["192.0.2.1"]
    assert discover_policy("real.acme.test", dns)[2] == "quarantine"


@pytest.mark.parametrize("mode,expected", [("r", "pass"), ("s", "fail")])
def test_relaxed_and_strict_alignment(mode, expected):
    email = message(sender="a@acme.test")
    email.headers = [(k, "<bounce@mail.acme.test>" if k == "Return-Path" else v) for k, v in email.headers]
    dns = RecordedDNS({"mail.acme.test TXT": ["v=spf1 ip4:192.0.2.10 -all"],
                       "_dmarc.acme.test TXT": [f"v=DMARC1; p=reject; aspf={mode}"]})
    assert analyse_authentication(email, dns)["effective"]["dmarc"]["result"] == expected


def test_reported_results_count_only_from_the_named_server():
    email = message(extra="Authentication-Results: mx.kitelabs.test; spf=pass (ok; really) smtp.mailfrom=a@acme.test; dmarc=fail header.from=acme.test\n")
    found = reported(email, "mx.kitelabs.test")
    assert [(r["result"].method, r["result"].result, r["trusted"]) for r in found] == [("spf", "pass", True), ("dmarc", "fail", True)]
    assert found[0]["result"].domain == "acme.test"
    assert not any(r["trusted"] for r in reported(email, ""))
    assert analyse_authentication(email, None, "mx.kitelabs.test")["effective"]["dmarc"]["result"] == "fail"
    assert analyse_authentication(email, None)["effective"]["dmarc"]["result"] == "none"
