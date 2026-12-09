import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import func, select

from app.database import SessionLocal
from app.ingest import ingest_indicator
from app.models import Feed, Indicator, IndicatorSource
from app.normalize import InvalidIndicator


def unique_domain() -> str:
    return f"{uuid.uuid4().hex[:10]}.evil-test.com"


@pytest.fixture
def db():
    session = SessionLocal()
    yield session
    session.rollback()
    session.close()


@pytest.fixture
def feeds(db):
    created = [Feed(name=f"test-feed-{uuid.uuid4().hex[:8]}", transport="mock") for _ in range(2)]
    db.add_all(created)
    db.flush()
    return created


def count(db, model, **filters):
    stmt = select(func.count()).select_from(model)
    for column, value in filters.items():
        stmt = stmt.where(getattr(model, column) == value)
    return db.scalar(stmt)


def test_new_indicator_is_created_with_provenance(db, feeds):
    result = ingest_indicator(db, unique_domain().upper(), feeds[0].id, confidence=70)
    assert result.created and result.source_added
    assert result.indicator.value == result.indicator.value.lower()
    assert count(db, IndicatorSource, indicator_id=result.indicator.id) == 1


def test_same_indicator_in_different_formats_is_deduplicated(db, feeds):
    domain = unique_domain()
    first = ingest_indicator(db, domain, feeds[0].id)
    second = ingest_indicator(db, domain.replace(".", "[.]").upper(), feeds[1].id)
    assert second.created is False
    assert second.indicator.id == first.indicator.id
    assert count(db, Indicator, value=domain) == 1
    assert count(db, IndicatorSource, indicator_id=first.indicator.id) == 2


def test_reingesting_from_same_feed_does_not_duplicate_provenance(db, feeds):
    domain = unique_domain()
    ingest_indicator(db, domain, feeds[0].id, confidence=40)
    again = ingest_indicator(db, domain, feeds[0].id, confidence=60)
    assert again.created is False and again.source_added is False
    assert count(db, IndicatorSource, indicator_id=again.indicator.id) == 1
    assert again.indicator.confidence == 60


def test_indicator_confidence_is_highest_source_confidence(db, feeds):
    domain = unique_domain()
    ingest_indicator(db, domain, feeds[0].id, confidence=30)
    result = ingest_indicator(db, domain, feeds[1].id, confidence=85)
    assert result.indicator.confidence == 85


def test_first_and_last_seen_track_earliest_and_latest(db, feeds):
    domain = unique_domain()
    t_mid = datetime(2026, 1, 1, tzinfo=timezone.utc)
    t_late = datetime(2026, 2, 1, tzinfo=timezone.utc)
    t_early = datetime(2025, 12, 1, tzinfo=timezone.utc)
    ingest_indicator(db, domain, feeds[0].id, observed_at=t_mid)
    result = ingest_indicator(db, domain, feeds[1].id, observed_at=t_late)
    assert result.indicator.first_seen == t_mid and result.indicator.last_seen == t_late
    result = ingest_indicator(db, domain, feeds[0].id, observed_at=t_early)
    assert result.indicator.first_seen == t_early and result.indicator.last_seen == t_late


def test_invalid_indicator_is_rejected_and_not_stored(db, feeds):
    with pytest.raises(InvalidIndicator):
        ingest_indicator(db, "not an indicator", feeds[0].id)
    assert count(db, IndicatorSource, feed_id=feeds[0].id) == 0


@pytest.mark.parametrize("bad", [-1, 101])
def test_confidence_must_be_between_0_and_100(db, feeds, bad):
    with pytest.raises(ValueError):
        ingest_indicator(db, unique_domain(), feeds[0].id, confidence=bad)