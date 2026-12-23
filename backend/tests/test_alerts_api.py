import uuid

from sqlalchemy import select

from app.database import SessionLocal
from app.ingest import ingest_indicator
from app.models import Alert, Feed, User

RULES = "/api/v1/alerts/rules"
EVALUATE = "/api/v1/alerts/evaluate"


def make_indicator():
    with SessionLocal() as db:
        feed = Feed(
            name=f"test-alerts-{uuid.uuid4().hex[:8]}", transport="mock_json",
            url="unused.json", schedule_minutes=60,
        )
        db.add(feed)
        db.flush()
        value = f"{uuid.uuid4().hex}.example"
        indicator = ingest_indicator(db, value, feed.id, confidence=50).indicator
        indicator_id = str(indicator.id)
        db.commit()
        return indicator_id


def make_rule(client, headers, enabled=True):
    body = {
        "name": f"test-rule-{uuid.uuid4().hex[:8]}",
        "conditions": {"min_severity": 0},
        "enabled": enabled,
    }
    response = client.post(RULES, json=body, headers=headers)
    assert response.status_code == 201
    return response.json()


def disable_rule(client, headers, rule_id):
    client.patch(f"{RULES}/{rule_id}", json={"enabled": False}, headers=headers)


def alerts_for(rule_id):
    with SessionLocal() as db:
        rows = db.scalars(select(Alert).where(Alert.rule_id == uuid.UUID(rule_id)))
        return [(str(a.id), str(a.indicator_id)) for a in rows]


def user_id_for(email):
    with SessionLocal() as db:
        return str(db.scalar(select(User.id).where(User.email == email)))


def test_listing_alerts_requires_authentication(client):
    assert client.get("/api/v1/alerts").status_code == 401


def test_executive_cannot_list_alerts(client, headers_for):
    assert client.get("/api/v1/alerts", headers=headers_for("executive")).status_code == 403


def test_threat_hunter_cannot_create_rule(client, headers_for):
    body = {"name": "test-denied", "conditions": {"min_severity": 10}}
    assert client.post(RULES, json=body, headers=headers_for("threat_hunter")).status_code == 403


def test_threat_hunter_cannot_evaluate(client, headers_for):
    assert client.post(EVALUATE, headers=headers_for("threat_hunter")).status_code == 403


def test_rule_with_empty_conditions_is_rejected(client, headers_for):
    body = {"name": "test-empty", "conditions": {}}
    assert client.post(RULES, json=body, headers=headers_for("soc_analyst")).status_code == 422


def test_rule_with_unknown_indicator_type_is_rejected(client, headers_for):
    body = {"name": "test-badtype", "conditions": {"indicator_types": ["not_a_type"]}}
    assert client.post(RULES, json=body, headers=headers_for("soc_analyst")).status_code == 422


def test_rule_with_out_of_range_severity_is_rejected(client, headers_for):
    body = {"name": "test-badsev", "conditions": {"min_severity": 101}}
    assert client.post(RULES, json=body, headers=headers_for("soc_analyst")).status_code == 422


def test_evaluate_creates_one_alert_per_indicator(client, headers_for):
    headers = headers_for("soc_analyst")
    indicator_id = make_indicator()
    rule = make_rule(client, headers)
    first = client.post(EVALUATE, headers=headers)
    assert first.status_code == 200
    assert first.json()["alerts_created"] >= 1
    second = client.post(EVALUATE, headers=headers)
    assert second.json()["alerts_created"] == 0
    indicator_ids = [i for _, i in alerts_for(rule["id"])]
    assert indicator_id in indicator_ids
    assert len(indicator_ids) == len(set(indicator_ids))
    disable_rule(client, headers, rule["id"])


def test_disabled_rule_creates_no_alerts(client, headers_for):
    headers = headers_for("soc_analyst")
    make_indicator()
    rule = make_rule(client, headers, enabled=False)
    assert client.post(EVALUATE, headers=headers).status_code == 200
    assert alerts_for(rule["id"]) == []


def test_alert_status_follows_allowed_transitions(client, headers_for):
    headers = headers_for("soc_analyst")
    make_indicator()
    rule = make_rule(client, headers)
    client.post(EVALUATE, headers=headers)
    alert_id = alerts_for(rule["id"])[0][0]
    ok = client.patch(f"/api/v1/alerts/{alert_id}/status", json={"status": "acknowledged"}, headers=headers)
    assert ok.status_code == 200
    assert ok.json()["status"] == "acknowledged"
    skip = client.patch(f"/api/v1/alerts/{alert_id}/status", json={"status": "closed"}, headers=headers)
    assert skip.status_code == 409
    disable_rule(client, headers, rule["id"])


def test_alert_can_be_assigned_and_unassigned(client, headers_for, make_user):
    headers = headers_for("soc_analyst")
    make_indicator()
    rule = make_rule(client, headers)
    client.post(EVALUATE, headers=headers)
    alert_id = alerts_for(rule["id"])[0][0]
    target = user_id_for(make_user("soc_analyst"))
    url = f"/api/v1/alerts/{alert_id}/assignee"
    assigned = client.patch(url, json={"assignee_id": target}, headers=headers)
    assert assigned.status_code == 200
    assert assigned.json()["assignee_id"] == target
    missing = client.patch(url, json={"assignee_id": str(uuid.uuid4())}, headers=headers)
    assert missing.status_code == 404
    cleared = client.patch(url, json={"assignee_id": None}, headers=headers)
    assert cleared.json()["assignee_id"] is None
    disable_rule(client, headers, rule["id"])


def test_unknown_alert_returns_404(client, headers_for):
    url = f"/api/v1/alerts/{uuid.uuid4()}/status"
    response = client.patch(url, json={"status": "acknowledged"}, headers=headers_for("soc_analyst"))
    assert response.status_code == 404