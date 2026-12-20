import uuid

from app.database import SessionLocal
from app.ingest import ingest_indicator
from app.models import Feed, Incident, SecurityEvent


def make_match(source=None, with_incident=False):
    source = source or f"test-{uuid.uuid4().hex}"
    with SessionLocal() as db:
        feed = Feed(
            name=f"test-evapi-{uuid.uuid4().hex[:8]}", transport="mock_json",
            url="unused.json", schedule_minutes=60,
        )
        db.add(feed)
        db.flush()
        value = f"{uuid.uuid4().hex}.example"
        indicator = ingest_indicator(db, value, feed.id, confidence=50).indicator
        event = SecurityEvent(source=source, event_type="dns_query", observable=value, raw={})
        db.add(event)
        incident = None
        if with_incident:
            incident = Incident(title=f"test-incident-{uuid.uuid4().hex[:8]}")
            db.add(incident)
        db.commit()
        return {
            "source": source,
            "value": value,
            "indicator_id": str(indicator.id),
            "event_id": str(event.id),
            "incident_id": str(incident.id) if incident else None,
        }


def test_listing_events_requires_authentication(client):
    assert client.get("/api/v1/events").status_code == 401


def test_executive_cannot_list_events(client, headers_for):
    assert client.get("/api/v1/events", headers=headers_for("executive")).status_code == 403


def test_threat_hunter_cannot_ingest_events(client, headers_for):
    assert client.post("/api/v1/events/ingest", headers=headers_for("threat_hunter")).status_code == 403


def test_soc_analyst_cannot_link_incident(client, headers_for):
    data = make_match(with_incident=True)
    response = client.post(
        f"/api/v1/events/{data['event_id']}/link-incident",
        json={"incident_id": data["incident_id"]},
        headers=headers_for("soc_analyst"),
    )
    assert response.status_code == 403


def test_soc_analyst_can_ingest_and_correlate(client, headers_for):
    headers = headers_for("soc_analyst")
    ingest = client.post("/api/v1/events/ingest", headers=headers)
    assert ingest.status_code == 200
    body = ingest.json()
    assert body["created"] + body["duplicates"] == 9
    assert body["invalid"] == 0
    correlate = client.post("/api/v1/events/correlate", headers=headers)
    assert correlate.status_code == 200
    assert set(correlate.json()) == {"events_checked", "events_matched", "indicator_matches"}


def test_list_filters_and_pagination(client, headers_for):
    headers = headers_for("soc_analyst")
    client.post("/api/v1/events/ingest", headers=headers)
    filtered = client.get("/api/v1/events?event_type=failed_login", headers=headers).json()
    assert filtered and all(e["event_type"] == "failed_login" for e in filtered)
    assert len(client.get("/api/v1/events?limit=2", headers=headers).json()) <= 2
    assert client.get("/api/v1/events?limit=0", headers=headers).status_code == 422


def test_list_reports_matched_indicator_count(client, headers_for):
    data = make_match()
    events = client.get(f"/api/v1/events?source={data['source']}", headers=headers_for("threat_hunter")).json()
    assert len(events) == 1
    assert events[0]["matched_indicators"] == 1


def test_event_matches_endpoint(client, headers_for):
    data = make_match()
    response = client.get(f"/api/v1/events/{data['event_id']}/matches", headers=headers_for("threat_hunter"))
    assert response.status_code == 200
    matches = response.json()["matches"]
    assert [m["indicator_id"] for m in matches] == [data["indicator_id"]]
    assert matches[0]["status"] == "active"


def test_unknown_event_matches_returns_404(client, headers_for):
    response = client.get(f"/api/v1/events/{uuid.uuid4()}/matches", headers=headers_for("threat_hunter"))
    assert response.status_code == 404


def test_incident_responder_links_event_to_incident(client, headers_for):
    data = make_match(with_incident=True)
    headers = headers_for("incident_responder")
    url = f"/api/v1/events/{data['event_id']}/link-incident"
    first = client.post(url, json={"incident_id": data["incident_id"]}, headers=headers)
    assert first.status_code == 200
    assert first.json() == {"matched": 1, "newly_linked": 1}
    second = client.post(url, json={"incident_id": data["incident_id"]}, headers=headers)
    assert second.json() == {"matched": 1, "newly_linked": 0}


def test_link_unknown_incident_returns_404(client, headers_for):
    data = make_match()
    response = client.post(
        f"/api/v1/events/{data['event_id']}/link-incident",
        json={"incident_id": str(uuid.uuid4())},
        headers=headers_for("incident_responder"),
    )
    assert response.status_code == 404


def test_link_event_without_match_returns_409(client, headers_for):
    with SessionLocal() as db:
        event = SecurityEvent(source="test-sim", event_type="dns_query",
                              observable=f"{uuid.uuid4().hex}.benign", raw={})
        incident = Incident(title=f"test-incident-{uuid.uuid4().hex[:8]}")
        db.add_all([event, incident])
        db.commit()
        event_id, incident_id = str(event.id), str(incident.id)
    response = client.post(
        f"/api/v1/events/{event_id}/link-incident",
        json={"incident_id": incident_id},
        headers=headers_for("incident_responder"),
    )
    assert response.status_code == 409