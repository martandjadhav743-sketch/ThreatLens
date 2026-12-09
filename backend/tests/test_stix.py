import uuid

import pytest

from app.database import SessionLocal
from app.feeds.catalog import MOCK_FEEDS
from app.feeds.parsers import PARSERS, parse_stix
from app.feeds.runner import DATA_DIR, run_feed
from app.models import Feed

BUNDLE = (DATA_DIR / "mock_stix_bundle.json").read_text(encoding="utf-8")
SHA256 = "3b4f1c0a9d2e7b6c5a8f0e1d2c3b4a5968778695a4b3c2d1e0f9a8b7c6d5e4f3"


@pytest.fixture
def db():
    session = SessionLocal()
    yield session
    session.rollback()
    session.close()


def make_feed(db):
    feed = Feed(
        name=f"test-stix-{uuid.uuid4().hex[:8]}", transport="mock_stix",
        url="mock_stix_bundle.json", schedule_minutes=60,
    )
    db.add(feed)
    db.flush()
    return feed


def test_parses_supported_indicators_and_cve():
    records = parse_stix(BUNDLE)
    assert len(records) == 8
    assert [r.value for r in records if r.value] == [
        "203.0.113.50", "198.51.100.200", "stix-c2.example",
        "http://stix-c2.example/payload.bin", SHA256, "CVE-2021-44228",
    ]


def test_compound_and_unsupported_patterns_become_empty_values():
    records = parse_stix(BUNDLE)
    assert sum(1 for r in records if not r.value) == 2


def test_revoked_indicators_are_skipped():
    assert "192.0.2.99" not in [r.value for r in parse_stix(BUNDLE)]


def test_confidence_and_timestamps_are_extracted():
    records = parse_stix(BUNDLE)
    assert records[0].confidence == 80
    assert records[1].confidence == 70
    assert records[0].observed_at.tzinfo is not None
    assert records[-2].value == "CVE-2021-44228"
    assert records[-2].confidence is None


def test_rejects_non_bundle_json():
    with pytest.raises(ValueError):
        parse_stix('{"indicators": []}')


def test_rejects_malformed_json():
    with pytest.raises(ValueError):
        parse_stix("{not json")


def test_stix_transport_is_registered_and_in_catalog():
    assert PARSERS["mock_stix"] is parse_stix
    assert any(d["transport"] == "mock_stix" for d in MOCK_FEEDS)


def test_ingest_counts_valid_and_invalid_records(db):
    stats = run_feed(db, make_feed(db))
    assert stats.received == 8
    assert stats.invalid == 2
    assert stats.created + stats.deduplicated == 6


def test_rerunning_stix_feed_creates_nothing_new(db):
    feed = make_feed(db)
    run_feed(db, feed)
    assert run_feed(db, feed).created == 0


def test_stix_indicator_overlaps_existing_feeds_after_normalisation(db):
    feed = make_feed(db)
    first = run_feed(db, feed)
    assert first.created + first.deduplicated == 6
    assert run_feed(db, feed).deduplicated == 6