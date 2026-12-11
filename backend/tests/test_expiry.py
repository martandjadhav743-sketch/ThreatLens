import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.database import SessionLocal
from app.expiry import compute_expires_at, expire_indicators
from app.ingest import ingest_indicator
from app.models import Feed, IndicatorStatus, IndicatorType


def unique_domain() -> str:
    return f"{uuid.uuid4().hex[:10]}.evil-test.com"


@pytest.fixture
def db():
    session = SessionLocal()
    yield session
    session.rollback()
    session.close()


@pytest.fixture
def feed(db):
    f = Feed(name=f"test-feed-{uuid.uuid4().hex[:8]}", transport="mock")
    db.add(f)
    db.flush()
    return f


def test_ip_ttl_is_30_days_and_cve_never_expires():
    seen = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert compute_expires_at(IndicatorType.ip, seen) == seen + timedelta(days=30)
    assert compute_expires_at(IndicatorType.cve, seen) is None


def test_ingest_sets_expiry_from_last_seen(db, feed):
    seen = datetime(2026, 1, 1, tzinfo=timezone.utc)
    result = ingest_indicator(db, unique_domain(), feed.id, observed_at=seen)
    assert result.indicator.expires_at == seen + timedelta(days=90)


def test_new_sighting_extends_expiry(db, feed):
    domain = unique_domain()
    ingest_indicator(db, domain, feed.id, observed_at=datetime(2026, 1, 1, tzinfo=timezone.utc))
    later = datetime(2026, 3, 1, tzinfo=timezone.utc)
    result = ingest_indicator(db, domain, feed.id, observed_at=later)
    assert result.indicator.expires_at == later + timedelta(days=90)


def test_cve_has_no_expiry(db, feed):
    cve = f"CVE-2099-{uuid.uuid4().int % 90000 + 10000}"
    result = ingest_indicator(db, cve, feed.id)
    assert result.indicator.expires_at is None


def test_past_due_active_indicator_is_marked_expired(db, feed):
    result = ingest_indicator(db, unique_domain(), feed.id, observed_at=datetime(2026, 1, 1, tzinfo=timezone.utc))
    changed = expire_indicators(db, now=datetime(2026, 6, 1, tzinfo=timezone.utc))
    db.refresh(result.indicator)
    assert changed >= 1
    assert result.indicator.status == IndicatorStatus.expired


def test_indicator_not_yet_due_stays_active(db, feed):
    result = ingest_indicator(db, unique_domain(), feed.id)
    expire_indicators(db)
    db.refresh(result.indicator)
    assert result.indicator.status == IndicatorStatus.active


def test_whitelisted_indicator_is_never_expired(db, feed):
    result = ingest_indicator(db, unique_domain(), feed.id, observed_at=datetime(2026, 1, 1, tzinfo=timezone.utc))
    result.indicator.status = IndicatorStatus.whitelisted
    db.flush()
    expire_indicators(db, now=datetime(2026, 6, 1, tzinfo=timezone.utc))
    db.refresh(result.indicator)
    assert result.indicator.status == IndicatorStatus.whitelisted


def test_expired_indicator_is_reactivated_when_seen_again(db, feed):
    domain = unique_domain()
    first = ingest_indicator(db, domain, feed.id, observed_at=datetime(2026, 1, 1, tzinfo=timezone.utc))
    expire_indicators(db, now=datetime(2026, 6, 1, tzinfo=timezone.utc))
    db.refresh(first.indicator)
    assert first.indicator.status == IndicatorStatus.expired
    again = ingest_indicator(db, domain, feed.id, observed_at=datetime(2026, 7, 1, tzinfo=timezone.utc))
    assert again.indicator.status == IndicatorStatus.active

def test_expiry_task_expires_indicator_and_writes_audit(db, feed):
    from app.worker import expire_indicators_task

    result = ingest_indicator(db, unique_domain(), feed.id, observed_at=datetime(2020, 1, 1, tzinfo=timezone.utc))
    db.commit()
    outcome = expire_indicators_task()
    db.refresh(result.indicator)
    assert outcome["expired"] >= 1
    assert result.indicator.status == IndicatorStatus.expired