import uuid

import pytest

from app.database import SessionLocal
from app.feeds.catalog import MOCK_FEEDS, seed_feeds


@pytest.fixture(autouse=True)
def seeded_feeds():
    with SessionLocal() as db:
        seed_feeds(db)
        db.commit()


def feed_id(client, headers, name):
    feeds = client.get("/api/v1/feeds", headers=headers).json()
    return next(f["id"] for f in feeds if f["name"] == name)


def test_listing_feeds_requires_authentication(client):
    assert client.get("/api/v1/feeds").status_code == 401


def test_soc_analyst_cannot_list_feeds(client, headers_for):
    assert client.get("/api/v1/feeds", headers=headers_for("soc_analyst")).status_code == 403


def test_administrator_sees_all_mock_feeds(client, headers_for):
    response = client.get("/api/v1/feeds", headers=headers_for("administrator"))
    assert response.status_code == 200
    assert {d["name"] for d in MOCK_FEEDS} <= {f["name"] for f in response.json()}


def test_security_engineer_can_poll_a_feed(client, headers_for):
    headers = headers_for("security_engineer")
    response = client.post(f"/api/v1/feeds/{feed_id(client, headers, 'mock-otx-pulses')}/poll", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["received"] == 6
    assert body["invalid"] == 1
    assert body["created"] + body["deduplicated"] + body["invalid"] == body["received"]


def test_polling_twice_creates_nothing_new(client, headers_for):
    headers = headers_for("administrator")
    url = f"/api/v1/feeds/{feed_id(client, headers, 'mock-abuse-ip')}/poll"
    client.post(url, headers=headers)
    assert client.post(url, headers=headers).json()["created"] == 0


def test_soc_analyst_cannot_poll(client, headers_for):
    admin = headers_for("administrator")
    url = f"/api/v1/feeds/{feed_id(client, admin, 'mock-feodo-c2')}/poll"
    assert client.post(url, headers=headers_for("soc_analyst")).status_code == 403


def test_disabled_feed_cannot_be_polled(client, headers_for):
    headers = headers_for("administrator")
    fid = feed_id(client, headers, "mock-threatfox")
    try:
        assert client.patch(f"/api/v1/feeds/{fid}", json={"enabled": False}, headers=headers).json()["enabled"] is False
        response = client.post(f"/api/v1/feeds/{fid}/poll", headers=headers)
        assert response.status_code == 409
    finally:
        client.patch(f"/api/v1/feeds/{fid}", json={"enabled": True}, headers=headers)


def test_unknown_feed_returns_404(client, headers_for):
    response = client.post(f"/api/v1/feeds/{uuid.uuid4()}/poll", headers=headers_for("administrator"))
    assert response.status_code == 404


def test_poll_is_written_to_audit_log(client, headers_for):
    headers = headers_for("administrator")
    client.post(f"/api/v1/feeds/{feed_id(client, headers, 'mock-urlhaus')}/poll", headers=headers)
    entries = client.get("/api/v1/audit-log?limit=50", headers=headers).json()
    polled = [e for e in entries if e["action"] == "feed.polled"]
    assert polled and "received" in polled[0]["details"]