"""Parser, indicators, scoring, safety and the development dataset."""
import json
import socket
from pathlib import Path

import pytest

from phishcheck.analyse import CATALOGUE, analyse, load_config
from phishcheck.evaluate import run
from phishcheck.message import MAX_BYTES, EmailError, parse

ROOT = Path(__file__).resolve().parents[1]


def mail(sender="a@acme.test", headers="", body="hi", to="p@kitelabs.test"):
    return f"From: {sender}\nTo: {to}\n{headers}\n{body}".encode()


def html(body, **kwargs):
    return mail(headers="Content-Type: text/html\n", body=body, **kwargs)


def attachment(filename, data="hello"):
    return mail(headers="MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=x\n",
                body=f'--x\nContent-Disposition: attachment; filename="{filename}"\n\n{data}\n--x--\n')


def rules(raw):
    return {f["id"] for f in analyse(raw)["findings"]}


@pytest.mark.parametrize("rule,positive,negative", [
    ("HDR-01", mail('"x@bank.test" <a@evil.test>'), mail('"x@acme.test" <a@acme.test>')),
    ("HDR-02", mail(headers="Reply-To: b@evil.test\n"), mail(headers="Reply-To: b@mail.acme.test\n")),
    ("HDR-03", mail(headers="Return-Path: <b@evil.test>\n"), mail(headers="Return-Path: <b@acme.test>\n")),
    ("HDR-04", mail(headers="From: b@evil.test\n"), mail()),
    ("URL-01", html('<a href="http://evil.test">acme.test</a>'), html('<a href="http://acme.test/x">www.acme.test</a>')),
    ("URL-02", mail(body="http://192.0.2.1/x"), mail(body="http://acme.test/x?e=a@b.test")),
    ("URL-03", mail(body="http://xn--exmple-cua.test/"), mail(body="http://example.test/")),
    ("URL-04", mail(body="http://acrne.test/"), mail(body="http://acme.test/")),
    ("URL-05", mail(body="https://bit.ly/x"), mail(body="https://bit.ly.acme.test/x")),
    ("ATT-01", attachment("run.js"), attachment("notes.txt")),
    ("ATT-02", attachment("a.pdf.exe"), attachment("a.v2.pdf", "%PDF-1.7")),
])
def test_each_indicator_has_a_positive_and_a_negative_case(rule, positive, negative):
    assert rule in rules(positive)
    assert rule not in rules(negative)


def test_every_finding_is_explained_and_has_evidence():
    result = analyse(mail('"x@bank.test" <a@evil.test>', body="http://192.0.2.1/"))
    for f in result["findings"]:
        assert f["evidence"] and f["why"] and f["impact"] and f["action"] and f["points"] > 0
    assert set(load_config()["points"]) == set(CATALOGUE) | {"AUTH-02-soft"}


def test_score_is_capped_and_banded():
    config = load_config()
    config["points"] = {k: 80 for k in config["points"]}
    result = analyse(mail('"x@bank.test" <a@evil.test>', body="http://192.0.2.1/"), config=config)
    assert (result["score"], result["band"]) == (100, "high")
    assert analyse(mail())["band"] == "low"


def test_malformed_and_oversized_input():
    with pytest.raises(EmailError):
        parse(b"just some text")
    with pytest.raises(EmailError):
        parse(b"From: a@b.test\n\n" + b"x" * MAX_BYTES)
    analyse(b"From: =?bogus?q?x?= <a@b.test>\nContent-Type: text/plain; charset=nonsense\n\n\xff\xfe http://[bad")


def test_link_and_part_limits_are_reported():
    many = " ".join(f"http://h{i}.test/" for i in range(300))
    email = parse(mail(body=many))
    assert len(email.links) == 200 and email.notes


def test_analysis_opens_no_network_connection(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("network used")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    analyse(mail(body="http://192.0.2.1/ https://bit.ly/x"))
    run(ROOT, "dev")


def test_development_messages_raise_exactly_the_expected_indicators():
    for row in run(ROOT, "dev")["rows"]:
        assert row["indicators"] == sorted(row["expected"]), row["file"]


def test_published_samples_use_only_reserved_domains():
    labels = json.loads((ROOT / "sample-data" / "labels.json").read_text())["messages"]
    for name in labels:
        for _, address in parse((ROOT / "sample-emails" / name).read_bytes()).addresses("From"):
            assert address.endswith((".test", ".example"))
