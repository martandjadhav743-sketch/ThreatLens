import uuid
from pathlib import Path

import pytest

from app.database import SessionLocal
from app.feeds.catalog import MOCK_FEEDS
from app.feeds.parsers import RawRecord, parse_csv, parse_json
from app.feeds.runner import DATA_DIR, ingest_records, load_records
from app.models import Feed
from app.normalize import InvalidIndicator, normalize_indicator


@pytest.fixture
def db():
    session = SessionLocal()
    yield session
    session.rollback()
    session.close()


@pytest.fixture
def feed(db):
    created = Feed(name=f"test-feed-{uuid.uuid4().hex[:8]}", transport="mock_json", url="mock_otx_pulses.json")
    db.add(created)
    db.flush()
    return created


def test_parse_json_records():
    text = '{"indicators": [{"value": "evil.example", "confidence": 80, "observed_at": "2026-11-01T00:00:00Z"}, "1.2.3.4"]}'
    records = parse_json(text)
    assert records[0].value == "evil.example" and records[0].confidence == 80
    assert records[0].observed_at.year == 2026
    assert records[1] == RawRecord(value="1.2.3.4")


def test_parse_json_rejects_bad_shape():
    with pytest.raises(ValueError):
        parse_json('{"something": "else"}')


def test_parse_csv_records():
    records = parse_csv("indicator,confidence,observed_at\n1.2.3.4,70,2026-11-01T00:00:00Z\n")
    assert records[0].value == "1.2.3.4" and records[0].confidence == 70


def test_parse_csv_requires_indicator_column():
    with pytest.raises(ValueError):
        parse_csv("ip,score\n1.2.3.4,5\n")


@pytest.mark.parametrize("definition", MOCK_FEEDS, ids=lambda d: d["name"])
def test_every_mock_feed_file_parses(definition):
    feed = Feed(name=definition["name"], transport=definition["transport"], url=definition["url"])
    assert len(load_records(feed)) >= 4


def test_mock_feeds_overlap_after_normalisation():
    values = []
    for definition in MOCK_FEEDS:
        feed = Feed(name=definition["name"], transport=definition["transport"], url=definition["url"])
        for record in load_records(feed):
            try:
                values.append(normalize_indicator(record.value).value)
            except InvalidIndicator:
                pass
    assert len(set(values)) < len(values)
    assert len(MOCK_FEEDS) >= 6


def test_ingest_records_counts_new_duplicate_and_invalid(db, feed):
    a, b, c = (f"{uuid.uuid4().hex[:10]}.evil-test.com" for _ in range(3))
    records = [
        RawRecord(a), RawRecord(a.replace(".", "[.]").upper()), RawRecord(b),
        RawRecord("garbage value"), RawRecord(c, confidence=101),
    ]
    stats = ingest_records(db, feed, records)
    assert (stats.received, stats.created, stats.deduplicated, stats.invalid) == (5, 2, 1, 2)


def test_rerunning_a_feed_creates_nothing_new(db, feed):
    values = [RawRecord(f"{uuid.uuid4().hex[:10]}.evil-test.com") for _ in range(3)]
    ingest_records(db, feed, values)
    stats = ingest_records(db, feed, values)
    assert stats.created == 0 and stats.deduplicated == 3


def test_run_sets_last_polled_at(db, feed):
    assert feed.last_polled_at is None
    ingest_records(db, feed, [])
    assert feed.last_polled_at is not None


def test_feed_path_cannot_escape_data_directory():
    feed = Feed(name="evil", transport="mock_json", url="../../.env")
    with pytest.raises(ValueError):
        load_records(feed)
    assert DATA_DIR.name == "feeds"


def test_unknown_transport_is_rejected():
    with pytest.raises(ValueError):
        load_records(Feed(name="x", transport="http", url="mock_otx_pulses.json"))