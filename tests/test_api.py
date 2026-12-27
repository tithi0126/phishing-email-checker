from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from phishcheck.api import create_app

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "sample-emails" / "dev" / "phish-combined.eml"


@pytest.fixture
def client(tmp_path):
    app = create_app(tmp_path / "t.db", ROOT / "sample-data" / "dns.json")
    return TestClient(app, base_url="http://127.0.0.1")


def test_upload_history_report_delete(client, tmp_path):
    made = client.post("/api/analyses", files={"file": ("a.eml", SAMPLE.read_bytes())}).json()
    assert made["band"] == "high" and made["authentication"]["effective"]["dmarc"]["source"] == "simulated"
    assert client.get("/api/analyses").json()[0]["id"] == made["id"]
    assert "AUTH-01" in client.get(f"/api/analyses/{made['id']}/report").text
    assert b"Received: from" not in (tmp_path / "t.db").read_bytes()  # raw mail is not stored
    assert client.delete(f"/api/analyses/{made['id']}").status_code == 200
    assert client.get(f"/api/analyses/{made['id']}").status_code == 404


def test_bad_input_and_foreign_requests_are_refused(client):
    assert client.post("/api/analyses", data={"text": ""}).status_code == 422
    assert client.post("/api/analyses", data={"text": "hello"}).status_code == 422
    foreign = client.post("/api/analyses", data={"text": "From: a@b.test\n\nx"}, headers={"Origin": "https://evil.test"})
    assert foreign.status_code == 403
    assert client.get("/api/analyses", headers={"Host": "evil.test"}).status_code == 400
