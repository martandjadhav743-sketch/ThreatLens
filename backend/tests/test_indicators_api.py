import uuid

import pytest
from sqlalchemy import select
from app.database import SessionLocal
from app.models import Indicator, IndicatorType

URL = "/api/v1/indicators"


@pytest.fixture
def seeded():
    tag = uuid.uuid4().hex[:8]
    rows = [
        (IndicatorType.ip, f"10.{i}.{i}.{i}", 10 + i * 20) for i in range(1, 4)
    ] + [(IndicatorType.domain, f"{tag}-mock.example", 70)]
    with SessionLocal() as db:
        for kind, value, score in rows:
            exists = db.query(Indicator).filter_by(type=kind, value=value).first()
            if exists is None:
                db.add(Indicator(type=kind, value=value, severity_score=score))
        db.commit()


def test_requires_login(client):
    assert client.get(URL).status_code == 401


def test_executive_is_forbidden(client, headers_for):
    assert client.get(URL, headers=headers_for("executive")).status_code == 403


def test_list_returns_page_shape(client, headers_for, seeded):
    body = client.get(URL, headers=headers_for("soc_analyst")).json()
    assert set(body) == {"items", "total", "page", "page_size"}
    assert body["page"] == 1 and body["page_size"] == 25
    assert body["total"] >= 4


def test_filter_by_type(client, headers_for, seeded):
    body = client.get(URL, params={"type": "domain"}, headers=headers_for("soc_analyst")).json()
    assert body["items"] and all(i["type"] == "domain" for i in body["items"])


def test_filter_by_severity_range(client, headers_for, seeded):
    params = {"min_severity": 30, "max_severity": 70}
    items = client.get(URL, params=params, headers=headers_for("soc_analyst")).json()["items"]
    assert items and all(30 <= i["severity_score"] <= 70 for i in items)


def test_sort_ascending_by_severity(client, headers_for, seeded):
    params = {"sort_by": "severity_score", "order": "asc"}
    scores = [i["severity_score"] for i in client.get(URL, params=params, headers=headers_for("soc_analyst")).json()["items"]]
    assert scores == sorted(scores)


def test_pagination_pages_do_not_overlap(client, headers_for, seeded):
    h = headers_for("soc_analyst")
    p1 = client.get(URL, params={"page_size": 2, "page": 1}, headers=h).json()
    p2 = client.get(URL, params={"page_size": 2, "page": 2}, headers=h).json()
    assert len(p1["items"]) == 2
    ids1 = {i["id"] for i in p1["items"]}
    assert ids1.isdisjoint({i["id"] for i in p2["items"]})


def test_invalid_page_size_is_rejected(client, headers_for):
    r = client.get(URL, params={"page_size": 1000}, headers=headers_for("soc_analyst"))
    assert r.status_code == 422

def _add_indicator(value, notes=None):
    with SessionLocal() as db:
        db.add(Indicator(type=IndicatorType.domain, value=value, notes=notes, severity_score=5))
        db.commit()


def test_search_matches_part_of_value(client, headers_for):
    tag = uuid.uuid4().hex[:10]
    _add_indicator(f"{tag}-search.example")
    items = client.get(URL, params={"q": tag.upper()}, headers=headers_for("soc_analyst")).json()["items"]
    assert [i["value"] for i in items] == [f"{tag}-search.example"]


def test_search_matches_notes_with_full_text(client, headers_for):
    tag = uuid.uuid4().hex[:10]
    _add_indicator(f"{tag}-notes.example", notes=f"mock beacon observed {tag}")
    items = client.get(URL, params={"q": f"beacon {tag}"}, headers=headers_for("soc_analyst")).json()["items"]
    assert [i["value"] for i in items] == [f"{tag}-notes.example"]


def test_search_treats_percent_as_plain_text(client, headers_for, seeded):
    items = client.get(URL, params={"q": "%"}, headers=headers_for("soc_analyst")).json()["items"]
    assert all("%" in i["value"] for i in items)


def test_search_text_too_long_is_rejected(client, headers_for):
    r = client.get(URL, params={"q": "a" * 201}, headers=headers_for("soc_analyst"))
    assert r.status_code == 422

def _make_detailed_indicator():
    from sqlalchemy import select

    from app.feeds.catalog import seed_feeds
    from app.models import Enrichment, Feed, IndicatorSource

    with SessionLocal() as db:
        seed_feeds(db)
        db.commit()
        feed = db.scalars(select(Feed)).first()
        ind = Indicator(
            type=IndicatorType.domain, value=f"{uuid.uuid4().hex[:10]}-detail.example",
            severity_score=42, notes="mock analyst note",
        )
        db.add(ind)
        db.flush()
        db.add(IndicatorSource(indicator_id=ind.id, feed_id=feed.id, confidence=60))
        db.add(Enrichment(indicator_id=ind.id, provider="mock-local", data={"scope": "example"}))
        db.commit()
        return str(ind.id), feed.name


def test_detail_returns_sources_and_enrichment(client, headers_for):
    ind_id, feed_name = _make_detailed_indicator()
    body = client.get(f"{URL}/{ind_id}", headers=headers_for("soc_analyst")).json()
    assert body["id"] == ind_id and body["notes"] == "mock analyst note"
    assert body["sources"][0]["feed"] == feed_name and body["sources"][0]["confidence"] == 60
    assert body["enrichments"][0]["provider"] == "mock-local"
    assert body["enrichments"][0]["data"] == {"scope": "example"}


def test_detail_unknown_id_is_404(client, headers_for):
    r = client.get(f"{URL}/{uuid.uuid4()}", headers=headers_for("soc_analyst"))
    assert r.status_code == 404
    assert r.json()["detail"]["error_code"] == "indicator_not_found"


def test_detail_invalid_id_is_422(client, headers_for):
    assert client.get(f"{URL}/not-a-uuid", headers=headers_for("soc_analyst")).status_code == 422


def test_detail_requires_login(client):
    assert client.get(f"{URL}/{uuid.uuid4()}").status_code == 401


def test_detail_executive_is_forbidden(client, headers_for):
    assert client.get(f"{URL}/{uuid.uuid4()}", headers=headers_for("executive")).status_code == 403

def _new_indicator_id():
    with SessionLocal() as db:
        ind = Indicator(type=IndicatorType.domain, value=f"{uuid.uuid4().hex[:10]}-tag.example")
        db.add(ind)
        db.commit()
        return str(ind.id)


def test_add_tag_lowercases_and_shows_in_detail(client, headers_for):
    ind_id, tag = _new_indicator_id(), f"Phish-{uuid.uuid4().hex[:6]}"
    h = headers_for("soc_analyst")
    r = client.post(f"{URL}/{ind_id}/tags", json={"name": tag}, headers=h)
    assert r.status_code == 200 and r.json() == [tag.lower()]
    assert client.get(f"{URL}/{ind_id}", headers=h).json()["tags"] == [tag.lower()]


def test_adding_same_tag_twice_keeps_one(client, headers_for):
    ind_id, tag = _new_indicator_id(), f"dup-{uuid.uuid4().hex[:6]}"
    h = headers_for("soc_analyst")
    client.post(f"{URL}/{ind_id}/tags", json={"name": tag}, headers=h)
    r = client.post(f"{URL}/{ind_id}/tags", json={"name": tag.upper()}, headers=h)
    assert r.json() == [tag]


def test_tag_with_spaces_is_rejected(client, headers_for):
    r = client.post(f"{URL}/{_new_indicator_id()}/tags", json={"name": "bad tag"}, headers=headers_for("soc_analyst"))
    assert r.status_code == 422


def test_tag_unknown_indicator_is_404(client, headers_for):
    r = client.post(f"{URL}/{uuid.uuid4()}/tags", json={"name": "x1"}, headers=headers_for("soc_analyst"))
    assert r.status_code == 404


def test_tag_requires_login(client):
    assert client.post(f"{URL}/{uuid.uuid4()}/tags", json={"name": "x1"}).status_code == 401


def test_executive_cannot_tag(client, headers_for):
    r = client.post(f"{URL}/{_new_indicator_id()}/tags", json={"name": "x1"}, headers=headers_for("executive"))
    assert r.status_code == 403

def test_notes_are_appended_not_overwritten(client, headers_for):
    ind_id, h = _new_indicator_id(), headers_for("soc_analyst")
    client.post(f"{URL}/{ind_id}/notes", json={"note": "first mock note"}, headers=h)
    r = client.post(f"{URL}/{ind_id}/notes", json={"note": "  second mock note  "}, headers=h)
    lines = r.json()["notes"].split("\n")
    assert len(lines) == 2
    assert lines[0].endswith("first mock note") and lines[1].endswith("second mock note")
    assert "UTC]" in lines[0] and "@threatlens-test.com" in lines[0]
    assert client.get(f"{URL}/{ind_id}", headers=h).json()["notes"] == r.json()["notes"]


def test_empty_note_is_rejected(client, headers_for):
    r = client.post(f"{URL}/{_new_indicator_id()}/notes", json={"note": "   "}, headers=headers_for("soc_analyst"))
    assert r.status_code == 422


def test_too_long_note_is_rejected(client, headers_for):
    r = client.post(f"{URL}/{_new_indicator_id()}/notes", json={"note": "a" * 2001}, headers=headers_for("soc_analyst"))
    assert r.status_code == 422


def test_note_unknown_indicator_is_404(client, headers_for):
    r = client.post(f"{URL}/{uuid.uuid4()}/notes", json={"note": "x"}, headers=headers_for("soc_analyst"))
    assert r.status_code == 404


def test_note_requires_login(client):
    assert client.post(f"{URL}/{uuid.uuid4()}/notes", json={"note": "x"}).status_code == 401


def test_executive_cannot_add_note(client, headers_for):
    r = client.post(f"{URL}/{_new_indicator_id()}/notes", json={"note": "x"}, headers=headers_for("executive"))
    assert r.status_code == 403

def _seed_techniques():
    from app.seed import seed_attack_techniques

    with SessionLocal() as db:
        seed_attack_techniques(db)


def test_map_technique_shows_in_response_and_detail(client, headers_for):
    _seed_techniques()
    ind_id, h = _new_indicator_id(), headers_for("soc_analyst")
    r = client.post(f"{URL}/{ind_id}/attack-techniques", json={"technique_id": "T1566"}, headers=h)
    assert r.status_code == 200
    assert r.json() == [{"technique_id": "T1566", "name": "Phishing", "tactic": "Initial Access"}]
    assert client.get(f"{URL}/{ind_id}", headers=h).json()["attack_techniques"] == r.json()


def test_mapping_same_technique_twice_keeps_one(client, headers_for):
    _seed_techniques()
    ind_id, h = _new_indicator_id(), headers_for("soc_analyst")
    client.post(f"{URL}/{ind_id}/attack-techniques", json={"technique_id": "T1110"}, headers=h)
    r = client.post(f"{URL}/{ind_id}/attack-techniques", json={"technique_id": "T1110"}, headers=h)
    assert [t["technique_id"] for t in r.json()] == ["T1110"]


def test_technique_not_in_catalog_is_404(client, headers_for):
    _seed_techniques()
    r = client.post(f"{URL}/{_new_indicator_id()}/attack-techniques", json={"technique_id": "T9999"}, headers=headers_for("soc_analyst"))
    assert r.status_code == 404 and r.json()["detail"]["error_code"] == "technique_not_found"


def test_bad_technique_format_is_422(client, headers_for):
    r = client.post(f"{URL}/{_new_indicator_id()}/attack-techniques", json={"technique_id": "phishing"}, headers=headers_for("soc_analyst"))
    assert r.status_code == 422


def test_map_technique_unknown_indicator_is_404(client, headers_for):
    r = client.post(f"{URL}/{uuid.uuid4()}/attack-techniques", json={"technique_id": "T1566"}, headers=headers_for("soc_analyst"))
    assert r.status_code == 404


def test_map_technique_requires_login(client):
    assert client.post(f"{URL}/{uuid.uuid4()}/attack-techniques", json={"technique_id": "T1566"}).status_code == 401


def test_executive_cannot_map_technique(client, headers_for):
    r = client.post(f"{URL}/{_new_indicator_id()}/attack-techniques", json={"technique_id": "T1566"}, headers=headers_for("executive"))
    assert r.status_code == 403

def test_add_relationship_shows_both_directions(client, headers_for):
    a, b, h = _new_indicator_id(), _new_indicator_id(), headers_for("soc_analyst")
    r = client.post(f"{URL}/{a}/relationships", json={"target_id": str(b), "relation": "resolves-to"}, headers=h)
    assert r.status_code == 200
    assert r.json()[0]["direction"] == "outgoing" and r.json()[0]["indicator_id"] == str(b)
    detail_b = client.get(f"{URL}/{b}", headers=h).json()
    assert detail_b["relationships"][0]["direction"] == "incoming"
    assert detail_b["relationships"][0]["indicator_id"] == str(a)


def test_duplicate_relationship_keeps_one(client, headers_for):
    a, b, h = _new_indicator_id(), _new_indicator_id(), headers_for("soc_analyst")
    body = {"target_id": str(b), "relation": "related-to"}
    client.post(f"{URL}/{a}/relationships", json=body, headers=h)
    r = client.post(f"{URL}/{a}/relationships", json=body, headers=h)
    assert len(r.json()) == 1


def test_relationship_to_self_is_422(client, headers_for):
    a = _new_indicator_id()
    r = client.post(f"{URL}/{a}/relationships", json={"target_id": str(a), "relation": "related-to"}, headers=headers_for("soc_analyst"))
    assert r.status_code == 422 and r.json()["detail"]["error_code"] == "invalid_relationship"


def test_relationship_unknown_target_is_404(client, headers_for):
    r = client.post(f"{URL}/{_new_indicator_id()}/relationships", json={"target_id": str(uuid.uuid4()), "relation": "related-to"}, headers=headers_for("soc_analyst"))
    assert r.status_code == 404 and r.json()["detail"]["error_code"] == "target_not_found"


def test_relationship_bad_type_is_422(client, headers_for):
    a, b = _new_indicator_id(), _new_indicator_id()
    r = client.post(f"{URL}/{a}/relationships", json={"target_id": str(b), "relation": "friends-with"}, headers=headers_for("soc_analyst"))
    assert r.status_code == 422


def test_relationship_requires_login(client):
    r = client.post(f"{URL}/{uuid.uuid4()}/relationships", json={"target_id": str(uuid.uuid4()), "relation": "related-to"})
    assert r.status_code == 401


def test_executive_cannot_add_relationship(client, headers_for):
    a, b = _new_indicator_id(), _new_indicator_id()
    r = client.post(f"{URL}/{a}/relationships", json={"target_id": str(b), "relation": "related-to"}, headers=headers_for("executive"))
    assert r.status_code == 403

def test_change_status_updates_indicator(client, headers_for):
    ind_id, h = _new_indicator_id(), headers_for("soc_analyst")
    r = client.patch(f"{URL}/{ind_id}/status", json={"status": "whitelisted", "reason": "Known internal scanner"}, headers=h)
    assert r.status_code == 200
    body = r.json()
    assert body["previous_status"] == "active" and body["status"] == "whitelisted" and body["changed"] is True
    assert client.get(f"{URL}/{ind_id}", headers=h).json()["status"] == "whitelisted"


def test_same_status_reports_unchanged(client, headers_for):
    ind_id, h = _new_indicator_id(), headers_for("soc_analyst")
    r = client.patch(f"{URL}/{ind_id}/status", json={"status": "active", "reason": "No change needed"}, headers=h)
    assert r.status_code == 200 and r.json()["changed"] is False


def test_status_change_writes_audit_entry(client, headers_for):
    from app.models import AuditLog

    ind_id, h = _new_indicator_id(), headers_for("soc_analyst")
    client.patch(f"{URL}/{ind_id}/status", json={"status": "under_review", "reason": "Needs a second look"}, headers=h)
    with SessionLocal() as db:
        entry = db.scalars(
            select(AuditLog).where(AuditLog.action == "indicator.status_changed", AuditLog.entity_id == str(ind_id))
        ).first()
    assert entry is not None
    assert entry.details["from"] == "active" and entry.details["to"] == "under_review"


def test_status_requires_reason(client, headers_for):
    r = client.patch(f"{URL}/{_new_indicator_id()}/status", json={"status": "expired"}, headers=headers_for("soc_analyst"))
    assert r.status_code == 422


def test_status_invalid_value_is_422(client, headers_for):
    r = client.patch(f"{URL}/{_new_indicator_id()}/status", json={"status": "deleted", "reason": "Trying it out"}, headers=headers_for("soc_analyst"))
    assert r.status_code == 422


def test_status_unknown_indicator_is_404(client, headers_for):
    r = client.patch(f"{URL}/{uuid.uuid4()}/status", json={"status": "expired", "reason": "Old data"}, headers=headers_for("soc_analyst"))
    assert r.status_code == 404


def test_status_requires_login(client):
    assert client.patch(f"{URL}/{uuid.uuid4()}/status", json={"status": "expired", "reason": "Old data"}).status_code == 401


def test_executive_cannot_change_status(client, headers_for):
    r = client.patch(f"{URL}/{_new_indicator_id()}/status", json={"status": "expired", "reason": "Old data"}, headers=headers_for("executive"))
    assert r.status_code == 403