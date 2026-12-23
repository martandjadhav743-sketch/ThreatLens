import json
import uuid

from sqlalchemy import select
from types import SimpleNamespace

import pytest
import redis

import app.realtime as realtime
from app.database import SessionLocal
from app.ingest import ingest_indicator
from app.models import Alert, Feed, User
from app.routers import stream as stream_module

INCIDENTS = "/api/v1/incidents"
STREAM = "/api/v1/stream"


class FakePubSub:
    def __init__(self, items):
        self.items = list(items)
        self.closed = False

    def get_message(self, ignore_subscribe_messages=False, timeout=0.0):
        if not self.items:
            return None
        item = self.items.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def close(self):
        self.closed = True


def raw(message):
    return {"type": "message", "data": json.dumps(message)}


class BrokenClient:
    def publish(self, *args, **kwargs):
        raise redis.ConnectionError("simulated outage")


def test_build_message_has_expected_fields():
    message = realtime.build_message("alert.created", "abc", severity=70)
    assert set(message) == {"type", "id", "at", "severity"}
    assert message["type"] == "alert.created"
    assert message["id"] == "abc"


def test_build_message_rejects_unknown_type():
    with pytest.raises(ValueError):
        realtime.build_message("user.deleted", "abc")


def test_format_sse_text():
    message = {"type": "alert.updated", "id": "abc", "at": "now"}
    text = realtime.format_sse(message)
    lines = text.split("\n")
    assert lines[0] == "event: alert.updated"
    assert json.loads(lines[1].removeprefix("data: ")) == message
    assert text.endswith("\n\n")


def test_publish_returns_false_when_redis_is_down(monkeypatch):
    monkeypatch.setattr(realtime, "_get_client", lambda: BrokenClient())
    assert realtime.publish("alert.created", "abc", severity=10) is False


def test_stream_events_forwards_valid_and_skips_bad_messages():
    good = {"type": "alert.created", "id": "abc", "at": "now"}
    pubsub = FakePubSub([
        raw(good),
        {"type": "message", "data": "not json"},
        raw({"type": "user.deleted", "id": "x"}),
    ])
    gen = stream_module.stream_events(pubsub, heartbeat_seconds=0, poll_seconds=0)
    assert next(gen) == ": connected\n\n"
    assert next(gen) == realtime.format_sse(good)
    assert next(gen) == ": keep-alive\n\n"
    gen.close()
    assert pubsub.closed is True


def test_stream_events_ends_cleanly_when_redis_fails():
    pubsub = FakePubSub([redis.ConnectionError("simulated outage")])
    output = list(stream_module.stream_events(pubsub, heartbeat_seconds=0, poll_seconds=0))
    assert output == [": connected\n\n"]
    assert pubsub.closed is True


def test_stream_requires_authentication(client):
    assert client.get(STREAM).status_code == 401


def test_executive_cannot_open_stream(client, headers_for):
    assert client.get(STREAM, headers=headers_for("executive")).status_code == 403


def test_stream_returns_503_when_redis_is_down(client, headers_for, monkeypatch):
    class DownRedis:
        @staticmethod
        def from_url(*args, **kwargs):
            raise redis.ConnectionError("simulated outage")

    monkeypatch.setattr(
        stream_module, "redis", SimpleNamespace(Redis=DownRedis, RedisError=redis.RedisError)
    )
    response = client.get(STREAM, headers=headers_for("soc_analyst"))
    assert response.status_code == 503


def test_stream_sends_event_stream_headers(client, headers_for, monkeypatch):
    class FakeClient:
        def pubsub(self):
            return FakePubSub([])

    class FakeRedis:
        @staticmethod
        def from_url(*args, **kwargs):
            client_obj = FakeClient()
            client_obj.pubsub = lambda: SimpleNamespace(subscribe=lambda channel: None, close=lambda: None)
            return client_obj

    monkeypatch.setattr(
        stream_module, "redis", SimpleNamespace(Redis=FakeRedis, RedisError=redis.RedisError)
    )
    monkeypatch.setattr(stream_module, "stream_events", lambda pubsub: iter([": connected\n\n"]))
    response = client.get(STREAM, headers=headers_for("soc_analyst"))
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert response.headers["cache-control"] == "no-cache"
    assert response.text == ": connected\n\n"


def test_creating_incident_publishes_lightweight_message(client, headers_for, monkeypatch):
    sent = []
    from app.routers import incidents as incidents_module

    monkeypatch.setattr(
        incidents_module, "publish", lambda event_type, entity_id, **fields: sent.append((event_type, str(entity_id), fields))
    )
    response = client.post(INCIDENTS, json={"title": "test-realtime"}, headers=headers_for("incident_responder"))
    assert response.status_code == 201
    assert sent == [("incident.created", response.json()["id"], {"status": "open"})]


def test_incident_creation_still_works_when_redis_is_down(client, headers_for, monkeypatch):
    monkeypatch.setattr(realtime, "_get_client", lambda: BrokenClient())
    response = client.post(INCIDENTS, json={"title": "test-redis-down"}, headers=headers_for("incident_responder"))
    assert response.status_code == 201

def test_incident_status_change_publishes_update(client, headers_for, monkeypatch):
    sent = []
    from app.routers import incidents as incidents_module

    monkeypatch.setattr(
        incidents_module, "publish", lambda event_type, entity_id, **fields: sent.append((event_type, str(entity_id), fields))
    )
    headers = headers_for("incident_responder")
    incident = client.post(INCIDENTS, json={"title": "test-realtime-status"}, headers=headers).json()
    response = client.patch(f"{INCIDENTS}/{incident['id']}/status", json={"status": "contained"}, headers=headers)
    assert response.status_code == 200
    assert sent[-1] == ("incident.updated", incident["id"], {"status": "contained"})

ALERTS = "/api/v1/alerts"


def make_indicator():
    with SessionLocal() as db:
        feed = Feed(
            name=f"test-realtime-{uuid.uuid4().hex[:8]}", transport="mock_json",
            url="unused.json", schedule_minutes=60,
        )
        db.add(feed)
        db.flush()
        value = f"{uuid.uuid4().hex}.example"
        ingest_indicator(db, value, feed.id, confidence=50)
        db.commit()


def evaluate_with_recorder(client, headers, monkeypatch):
    sent = []

    def recorder(event_type, entity_id, **fields):
        sent.append((event_type, str(entity_id), fields))

    from app import alerting as alerting_module
    from app.routers import alerts as alerts_module

    monkeypatch.setattr(alerting_module, "publish", recorder)
    monkeypatch.setattr(alerts_module, "publish", recorder)
    make_indicator()
    rule = client.post(
        f"{ALERTS}/rules",
        json={"name": f"test-rule-{uuid.uuid4().hex[:8]}", "conditions": {"min_severity": 0}},
        headers=headers,
    ).json()
    assert client.post(f"{ALERTS}/evaluate", headers=headers).status_code == 200
    client.patch(f"{ALERTS}/rules/{rule['id']}", json={"enabled": False}, headers=headers)
    with SessionLocal() as db:
        alert_ids = [str(a) for a in db.scalars(select(Alert.id).where(Alert.rule_id == uuid.UUID(rule["id"])))]
    return sent, alert_ids


def test_evaluate_publishes_alert_created(client, headers_for, monkeypatch):
    headers = headers_for("soc_analyst")
    sent, alert_ids = evaluate_with_recorder(client, headers, monkeypatch)
    assert alert_ids
    created = {entity_id: fields for event_type, entity_id, fields in sent if event_type == "alert.created"}
    for alert_id in alert_ids:
        assert set(created[alert_id]) == {"severity", "status"}
        assert created[alert_id]["status"] == "new"


def test_alert_status_change_publishes_update(client, headers_for, monkeypatch):
    headers = headers_for("soc_analyst")
    sent, alert_ids = evaluate_with_recorder(client, headers, monkeypatch)
    sent.clear()
    response = client.patch(f"{ALERTS}/{alert_ids[0]}/status", json={"status": "acknowledged"}, headers=headers)
    assert response.status_code == 200
    assert sent == [("alert.updated", alert_ids[0], {"status": "acknowledged"})]


def test_alert_assignment_publishes_update(client, headers_for, make_user, monkeypatch):
    headers = headers_for("soc_analyst")
    sent, alert_ids = evaluate_with_recorder(client, headers, monkeypatch)
    sent.clear()
    email = make_user("soc_analyst")
    with SessionLocal() as db:
        assignee_id = str(db.scalar(select(User.id).where(User.email == email)))
    response = client.patch(f"{ALERTS}/{alert_ids[0]}/assignee", json={"assignee_id": assignee_id}, headers=headers)
    assert response.status_code == 200
    assert sent == [("alert.updated", alert_ids[0], {"assignee_id": assignee_id})]