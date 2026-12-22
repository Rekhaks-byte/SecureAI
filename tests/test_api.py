"""API tests through FastAPI's TestClient (uses the temporary database from conftest.py)."""
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services import demo_service

LEVELS = ("SAFE", "SUSPICIOUS", "HIGH RISK", "CRITICAL")


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def test_health(client):
    j = client.get("/api/health").json()
    assert j["status"] == "ok" and j["database"] == "ok" and isinstance(j["model_loaded"], bool)


def test_scan_url_ok_and_saved(client):
    r = client.post("/api/scan-url", json={"url": "http://192.0.2.45/bank/verify.php"})
    assert r.status_code == 200 and r.json()["id"]
    assert client.get(f"/api/history/{r.json()['id']}").status_code == 200


def test_scan_url_all_demo_samples(client):
    for key in ("safe_url", "suspicious_url", "phishing_url", "ip_url"):
        r = client.post("/api/scan-url", json={"url": demo_service.SAMPLES[key]})
        assert r.status_code == 200 and r.json()["risk_level"] in LEVELS


def test_scan_url_safe_and_phishing(client):
    assert client.post("/api/scan-url", json={"url": "https://www.wikipedia.org/"}).json()["risk_level"] == "SAFE"
    r = client.post("/api/scan-url", json={"url": demo_service.SAMPLES["phishing_url"]}).json()
    assert r["risk_level"] in ("HIGH RISK", "CRITICAL")


def test_scan_url_rejects_bad_scheme(client):
    r = client.post("/api/scan-url", json={"url": "javascript:x"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_input"


def test_scan_url_rejects_missing_or_empty_body(client):
    for body in ({}, {"url": ""}, {"wrong": "x"}):
        r = client.post("/api/scan-url", json=body)
        assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_request"


def test_scan_qr_and_message(client):
    assert client.post("/api/scan-qr", json={"payload": "hello"}).json()["risk_level"] == "SAFE"
    r = client.post("/api/scan-message", json={"text": demo_service.SAMPLES["scam_message"]})
    assert r.status_code == 200 and "482913" not in r.json()["target"]


def test_scan_qr_message_reject_empty(client):
    assert client.post("/api/scan-qr", json={"payload": ""}).status_code == 422
    assert client.post("/api/scan-message", json={"text": ""}).status_code == 422
    assert client.post("/api/scan-message", json={"text": "   "}).status_code == 422


def test_apk_upload_rejects_wrong_extension(client):
    r = client.post("/api/analyze-apk", files={"file": ("a.txt", b"x")})
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_file"


def test_apk_upload_rejects_non_zip(client):
    assert client.post("/api/analyze-apk", files={"file": ("a.apk", b"notzip")}).status_code == 400


def test_apk_upload_accepts_valid_apk(client):
    import os
    p = demo_service.demo_apk_path("benign_notes")
    try:
        with open(p, "rb") as fh:
            r = client.post("/api/analyze-apk", files={"file": ("notes.apk", fh.read())})
    finally:
        os.remove(p)
    assert r.status_code == 200 and r.json()["risk_level"] == "SAFE"


def test_demo_apk_endpoints(client):
    assert client.post("/api/demo/apk/malicious_pattern").json()["risk_level"] == "CRITICAL"
    assert client.post("/api/demo/apk/benign_notes").json()["risk_level"] == "SAFE"
    assert client.post("/api/demo/apk/caution_social").json()["risk_level"] in ("SAFE", "SUSPICIOUS")


def test_demo_apk_unknown_key_404(client):
    r = client.post("/api/demo/apk/nope")
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"


def test_demo_apk_key_with_spaces_404(client):
    assert client.post("/api/demo/apk/%20%20malicious_pattern").status_code == 404


def test_history_list_filter_and_item(client):
    client.post("/api/scan-url", json={"url": "https://www.wikipedia.org/"})
    items = client.get("/api/history").json()
    assert isinstance(items, list) and items
    only_url = client.get("/api/history", params={"scan_type": "url"}).json()
    assert only_url and all(i["scan_type"] == "url" for i in only_url)
    assert len(client.get("/api/history", params={"limit": 1}).json()) == 1


def test_history_item_not_found(client):
    r = client.get("/api/history/99999999")
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"


def test_stats_shape(client):
    s = client.get("/api/stats").json()
    for k in ("total_scans", "threats", "phishing_detections", "apk_risks", "by_level", "security_score"):
        assert k in s
    assert s["total_scans"] >= 1 and 0 <= s["security_score"] <= 100


def test_model_info(client):
    j = client.get("/api/model-info").json()
    assert j["apk_engine"]["ml_malware_classifier"] is False and "risk_engine" in j


def test_demo_samples(client):
    j = client.get("/api/demo/samples").json()
    assert j["label"] == "SYNTHETIC TEST DATA" and "malicious_pattern" in j["apks"]


def test_assistant_answers(client):
    r = client.post("/api/assistant", json={"question": "what is READ_SMS"})
    assert r.status_code == 200 and "answer" in r.json()
    assert client.post("/api/assistant", json={"question": ""}).status_code == 422


def test_assistant_uses_scan_context(client):
    sid = client.post("/api/scan-url", json={"url": demo_service.SAMPLES["phishing_url"]}).json()["id"]
    r = client.post("/api/assistant", json={"question": "why is this risky?", "scan_id": sid})
    assert r.status_code == 200 and r.json()["source"] in ("local", "llm")


def test_clear_history_last(client):
    assert client.delete("/api/history").json()["deleted"] >= 1
    assert client.get("/api/history").json() == []
