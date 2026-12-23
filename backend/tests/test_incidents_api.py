import uuid

from sqlalchemy import select

from app.database import SessionLocal
from app.models import User

BASE = "/api/v1/incidents"


def user_id_for(email):
    with SessionLocal() as db:
        return str(db.scalar(select(User.id).where(User.email == email)))


def make_incident(client, headers, **extra):
    body = {"title": f"test-incident-{uuid.uuid4().hex[:8]}", **extra}
    response = client.post(BASE, json=body, headers=headers)
    assert response.status_code == 201
    return response.json()


def test_listing_incidents_requires_authentication(client):
    assert client.get(BASE).status_code == 401


def test_executive_cannot_list_incidents(client, headers_for):
    assert client.get(BASE, headers=headers_for("executive")).status_code == 403


def test_soc_analyst_cannot_create_incident(client, headers_for):
    response = client.post(BASE, json={"title": "test-denied"}, headers=headers_for("soc_analyst"))
    assert response.status_code == 403


def test_responder_creates_incident_with_timeline_entry(client, headers_for):
    headers = headers_for("incident_responder")
    incident = make_incident(client, headers, description="simulated")
    assert incident["status"] == "open"
    detail = client.get(f"{BASE}/{incident['id']}", headers=headers)
    assert detail.status_code == 200
    assert [e["event_type"] for e in detail.json()["timeline"]] == ["incident_created"]


def test_incident_with_lead_and_unknown_lead(client, headers_for, make_user):
    headers = headers_for("incident_responder")
    lead = user_id_for(make_user("soc_analyst"))
    incident = make_incident(client, headers, lead_id=lead)
    assert incident["lead_id"] == lead
    bad = client.post(BASE, json={"title": "test-badlead", "lead_id": str(uuid.uuid4())}, headers=headers)
    assert bad.status_code == 404


def test_incident_with_empty_title_is_rejected(client, headers_for):
    response = client.post(BASE, json={"title": ""}, headers=headers_for("incident_responder"))
    assert response.status_code == 422


def test_status_follows_allowed_transitions(client, headers_for):
    headers = headers_for("incident_responder")
    incident = make_incident(client, headers)
    url = f"{BASE}/{incident['id']}/status"
    skip = client.patch(url, json={"status": "closed"}, headers=headers)
    assert skip.status_code == 409
    ok = client.patch(url, json={"status": "contained"}, headers=headers)
    assert ok.status_code == 200
    assert ok.json()["status"] == "contained"


def test_notes_and_status_changes_appear_in_timeline_order(client, headers_for):
    headers = headers_for("incident_responder")
    incident = make_incident(client, headers)
    client.patch(f"{BASE}/{incident['id']}/status", json={"status": "contained"}, headers=headers)
    note = client.post(f"{BASE}/{incident['id']}/timeline", json={"text": "Isolated in simulation"}, headers=headers)
    assert note.status_code == 201
    timeline = client.get(f"{BASE}/{incident['id']}", headers=headers).json()["timeline"]
    assert [e["event_type"] for e in timeline] == ["incident_created", "status_changed", "note_added"]


def test_empty_note_is_rejected(client, headers_for):
    headers = headers_for("incident_responder")
    incident = make_incident(client, headers)
    response = client.post(f"{BASE}/{incident['id']}/timeline", json={"text": ""}, headers=headers)
    assert response.status_code == 422


def test_unknown_incident_returns_404(client, headers_for):
    headers = headers_for("incident_responder")
    missing = uuid.uuid4()
    assert client.get(f"{BASE}/{missing}", headers=headers).status_code == 404
    assert client.post(f"{BASE}/{missing}/timeline", json={"text": "x"}, headers=headers).status_code == 404


def test_list_can_filter_by_status(client, headers_for):
    headers = headers_for("incident_responder")
    incident = make_incident(client, headers)
    listed = client.get(BASE, params={"status": "open", "limit": 100}, headers=headers)
    assert listed.status_code == 200
    assert incident["id"] in [i["id"] for i in listed.json()]