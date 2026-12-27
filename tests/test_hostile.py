"""Hostile messages must be answered quickly and without a server error.

The unfinished-tag cases need Python's fixed HTML parser: on 3.12.7 they take over a minute.
"""
import time

import pytest
from fastapi.testclient import TestClient

from phishcheck.api import create_app
from phishcheck.message import MAX_BYTES

H = b"From: a@b.test\r\n"


def html(body):
    return H + b"Content-Type: text/html\r\n\r\n" + body


def nested(depth):
    opening = b"".join(b"Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n" % (i, i) for i in range(depth))
    return H + opening + b"\r\nx"


CASES = {
    "8-bit headers": b"From: \xff\xfe <a@b.test>\r\nSubject: caf\xe9\r\n\r\nx",
    "lone surrogate": H + b"Subject: =?utf-7?q?+2AA-?=\r\n\r\nx",
    "junk DKIM header": b"DKIM-Signature: v=1; d=\xff; b=??\r\n" + H + b"\r\nx",
    "long link text": html(b"<a href=http://x.test>" + b"a" * 100_000 + b"</a>"),
    "long display name": b'From: "' + b"a" * 100_000 + b'" <a@b.test>\r\n\r\nx',
    "long return path": H + b"Return-Path: " + b"a@" * 30_000 + b" x\r\nReceived: from x [203.0.113.5] by y\r\n\r\nx",
    "long host names": H + b"To: me@" + b"b" * 3000 + b".test\r\n\r\n"
                       + b" ".join(b"http://%s%d.test" % (b"a" * 3000, i) for i in range(200)),
    "unfinished tags": html(b"<a " * 100_000),
    "unfinished comments": html(b"<!--" * 100_000),
    "deeply nested parts": nested(3000),
    "deeply nested groups": H + b"To: " + b"a:" * 20_000 + b"\r\n\r\nx",
}


@pytest.fixture
def client(tmp_path):
    app = create_app(tmp_path / "a.db", "sample-data/dns.json")
    return TestClient(app, base_url="http://127.0.0.1", raise_server_exceptions=False)


@pytest.mark.parametrize("raw", CASES.values(), ids=CASES.keys())
def test_hostile_message(client, raw):
    started = time.perf_counter()
    reply = client.post("/api/analyses", files={"file": ("m.eml", raw)})
    assert reply.status_code in (200, 422)
    assert time.perf_counter() - started < 5
    assert client.get("/api/analyses").status_code == 200
    if reply.status_code == 200:
        assert client.get(f"/api/analyses/{reply.json()['id']}/report").status_code == 200


def test_oversized_request_is_refused(client):
    reply = client.post("/api/analyses", files={"file": ("m.eml", H + b"a" * (MAX_BYTES + 100_000))})
    assert reply.status_code == 413
