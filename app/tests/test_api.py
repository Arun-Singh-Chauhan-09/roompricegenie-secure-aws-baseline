import sys
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from fastapi.testclient import TestClient  # noqa: E402
from pricing_api.main import app  # noqa: E402

TEST_KEY = "test-only-key"  # not a real secret
BODY = {
    "hotel_id": "hotel-berlin-01",
    "base_price": 100,
    "occupancy": 0.7,
    "competitor_median": 110,
    "days_until_arrival": 14,
    "min_price": 60,
    "max_price": 200,
}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("PRICING_API_KEYS", f"old-key,{TEST_KEY}")
    return TestClient(app)


def test_health_is_public(client):
    assert client.get("/healthz").status_code == 200


def test_missing_key_is_rejected(client):
    assert client.post("/v1/price", json=BODY).status_code == 401


def test_wrong_key_is_rejected(client):
    assert client.post("/v1/price", json=BODY, headers={"x-api-key": "nope"}).status_code == 401


def test_any_active_key_works_for_rotation(client):
    for key in ("old-key", TEST_KEY):
        r = client.post("/v1/price", json=BODY, headers={"x-api-key": key})
        assert r.status_code == 200
        assert 60 <= r.json()["recommended_price"] <= 200


def test_unknown_fields_are_rejected(client):
    r = client.post("/v1/price", json={**BODY, "admin": True}, headers={"x-api-key": TEST_KEY})
    assert r.status_code == 422


def test_bad_hotel_id_is_rejected(client):
    r = client.post("/v1/price", json={**BODY, "hotel_id": "../../etc"}, headers={"x-api-key": TEST_KEY})
    assert r.status_code == 422


def test_security_headers_present(client):
    h = client.get("/healthz").headers
    assert h["x-content-type-options"] == "nosniff"
    assert h["cache-control"] == "no-store"
    assert "max-age" in h["strict-transport-security"]


def test_no_api_docs_exposed(client):
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_no_keys_configured_means_locked(monkeypatch):
    monkeypatch.setenv("PRICING_API_KEYS", "")
    c = TestClient(app)
    assert c.post("/v1/price", json=BODY, headers={"x-api-key": ""}).status_code == 401
