import json
import csv
import io
import uuid

import pytest

from app.database import SessionLocal
from app.models import Indicator, IndicatorType, Report, TLP

URL = "/api/v1/export/csv"
STIX_URL = "/api/v1/export/stix"
REPORT_URL = "/api/v1/reports"

@pytest.fixture
def export_rows():
    tag = uuid.uuid4().hex[:8]
    clear_value = f"10.export.{tag}.1"
    green_value = f"{tag}-green.example"
    with SessionLocal() as db:
        db.add(Indicator(type=IndicatorType.ip, value=clear_value,
                         tlp=TLP.clear, severity_score=10))
        db.add(Indicator(type=IndicatorType.domain, value=green_value,
                         tlp=TLP.green, severity_score=80))
        db.query(Indicator).filter(Indicator.value.in_([clear_value, green_value])).all()
        db.commit()
    return clear_value, green_value


def test_requires_login(client):
    assert client.get(URL, params={"tlp": "green"}).status_code == 401


def test_executive_is_forbidden(client, headers_for):
    response = client.get(URL, params={"tlp": "green"}, headers=headers_for("executive"))
    assert response.status_code == 403


def test_soc_analyst_is_forbidden(client, headers_for):
    response = client.get(URL, params={"tlp": "green"}, headers=headers_for("soc_analyst"))
    assert response.status_code == 403


def test_threat_hunter_exports_only_requested_tlp(client, headers_for, export_rows):
    clear_value, green_value = export_rows
    response = client.get(URL, params={"tlp": "green"}, headers=headers_for("threat_hunter"))
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert "threatlens-green-indicators.csv" in response.headers["content-disposition"]

    rows = list(csv.DictReader(io.StringIO(response.text)))
    values = {row["value"] for row in rows}
    assert green_value in values
    assert clear_value not in values
    assert all(row["tlp"] == "green" for row in rows)
    assert set(rows[0]) == {
        "type", "value", "severity_score", "confidence", "tlp", "status",
        "first_seen", "last_seen", "expires_at",
    }


def test_invalid_tlp_is_rejected(client, headers_for):
    response = client.get(URL, params={"tlp": "purple"}, headers=headers_for("threat_hunter"))
    assert response.status_code == 422

@pytest.fixture
def stix_rows():
    tag = uuid.uuid4().hex[:8]
    domain_value = f"{tag}-stix.example"
    cve_value = f"CVE-2099-{uuid.uuid4().int % 100000:05d}"
    with SessionLocal() as db:
        db.add(Indicator(type=IndicatorType.domain, value=domain_value,
                         tlp=TLP.green, severity_score=90, confidence=75))
        db.add(Indicator(type=IndicatorType.cve, value=cve_value,
                         tlp=TLP.green, severity_score=60))
        db.commit()
    return domain_value, cve_value


def test_stix_requires_login(client):
    assert client.get(STIX_URL, params={"tlp": "green"}).status_code == 401


def test_stix_executive_is_forbidden(client, headers_for):
    response = client.get(STIX_URL, params={"tlp": "green"}, headers=headers_for("executive"))
    assert response.status_code == 403


def test_stix_bundle_contains_only_requested_tlp(client, headers_for, stix_rows):
    domain_value, cve_value = stix_rows
    response = client.get(STIX_URL, params={"tlp": "green"}, headers=headers_for("threat_hunter"))
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/stix+json")
    assert "threatlens-green-stix.json" in response.headers["content-disposition"]

    bundle = response.json()
    assert bundle["type"] == "bundle"
    assert bundle["spec_version"] == "2.1"
    assert bundle["x_threatlens_tlp"] == "green"
    assert bundle["objects"]
    assert all(obj["x_threatlens_tlp"] == "green" for obj in bundle["objects"])

    domain = next(obj for obj in bundle["objects"] if obj.get("name") == domain_value)
    assert domain["type"] == "indicator"
    assert domain["pattern"] == f"[domain-name:value = '{domain_value}']"
    assert domain["pattern_type"] == "stix"
    assert domain["confidence"] == 75

    vulnerability = next(obj for obj in bundle["objects"] if obj.get("name") == cve_value)
    assert vulnerability["type"] == "vulnerability"
    assert vulnerability["external_references"] == [
        {"source_name": "cve", "external_id": cve_value}
    ]

@pytest.fixture
def report_rows():
    tag = uuid.uuid4().hex[:8]
    high_value = f"10.report.{tag}.1"
    low_value = f"10.report.{tag}.2"
    with SessionLocal() as db:
        db.add(Indicator(type=IndicatorType.ip, value=high_value,
                         tlp=TLP.clear, severity_score=90, confidence=80))
        db.add(Indicator(type=IndicatorType.ip, value=low_value,
                         tlp=TLP.clear, severity_score=20, confidence=40))
        db.add(Indicator(type=IndicatorType.domain, value=f"{tag}-other.example",
                         tlp=TLP.green, severity_score=95))
        db.commit()
        expected = db.query(Indicator).filter(Indicator.tlp == TLP.clear).count()
    return high_value, expected


def test_report_requires_login(client):
    response = client.post(REPORT_URL, json={"title": "Test", "tlp": "clear"})
    assert response.status_code == 401


def test_report_rejects_blank_title(client, headers_for):
    response = client.post(REPORT_URL, json={"title": "   ", "tlp": "clear"},
                           headers=headers_for("threat_hunter"))
    assert response.status_code == 422


def test_report_rejects_invalid_tlp(client, headers_for):
    response = client.post(REPORT_URL, json={"title": "Test", "tlp": "purple"},
                           headers=headers_for("threat_hunter"))
    assert response.status_code == 422


def test_executive_can_generate_tlp_scoped_report(client, headers_for, report_rows):
    high_value, expected_total = report_rows
    response = client.post(
        REPORT_URL,
        json={"title": "Executive Clear Summary", "tlp": "clear"},
        headers=headers_for("executive"),
    )
    assert response.status_code == 201

    body = response.json()
    assert body["report_type"] == "threat_summary"
    assert body["title"] == "Executive Clear Summary"

    summary = body["summary"]
    assert summary["tlp"] == "clear"
    assert summary["total_indicators"] == expected_total
    assert sum(summary["severity_counts"].values()) == expected_total
    assert sum(summary["type_counts"].values()) == expected_total
    assert sum(summary["status_counts"].values()) == expected_total
    assert all(item["tlp"] == "clear" for item in summary["top_indicators"])
    assert any(item["value"] == high_value for item in summary["top_indicators"])
    assert len(summary["top_indicators"]) <= 5

    with SessionLocal() as db:
        saved = db.get(Report, uuid.UUID(body["report_id"]))
        assert saved is not None
        assert saved.title == "Executive Clear Summary"
        assert saved.report_type == "threat_summary"
        assert saved.storage_ref == "inline:tlp:clear"