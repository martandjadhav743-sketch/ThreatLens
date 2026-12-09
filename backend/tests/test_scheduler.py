import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.database import SessionLocal
from app.feeds.runner import RunStats
from app.feeds.scheduler import feeds_due, poll_due_feeds
from app.models import Feed
from app.worker import celery_app

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def db():
    session = SessionLocal()
    yield session
    session.rollback()
    session.close()


def make_feed(db, url="mock_otx_pulses.json", **kwargs):
    feed = Feed(
        name=f"test-feed-{uuid.uuid4().hex[:8]}", transport="mock_json",
        url=url, schedule_minutes=10, **kwargs,
    )
    db.add(feed)
    db.flush()
    return feed


def test_never_polled_feed_is_due(db):
    feed = make_feed(db)
    assert feed in feeds_due(db, NOW)


def test_recently_polled_feed_is_not_due(db):
    feed = make_feed(db, last_polled_at=NOW - timedelta(minutes=5))
    assert feed not in feeds_due(db, NOW)


def test_feed_is_due_once_interval_has_elapsed(db):
    feed = make_feed(db, last_polled_at=NOW - timedelta(minutes=10))
    assert feed in feeds_due(db, NOW)


def test_disabled_feed_is_never_due(db):
    feed = make_feed(db, enabled=False)
    assert feed not in feeds_due(db, NOW)


def test_poll_due_feeds_runs_due_and_skips_others(db):
    due = make_feed(db)
    recent = make_feed(db, last_polled_at=NOW - timedelta(minutes=1))
    results = poll_due_feeds(db, NOW)
    assert isinstance(results[due.name], RunStats)
    assert results[due.name].received == 6
    assert recent.name not in results


def test_failing_feed_does_not_block_others(db):
    broken = make_feed(db, url="missing.json")
    good = make_feed(db)
    results = poll_due_feeds(db, NOW)
    assert results[broken.name].startswith("failed")
    assert isinstance(results[good.name], RunStats)


def test_polling_updates_last_polled_at(db):
    feed = make_feed(db)
    poll_due_feeds(db, NOW)
    assert feed.last_polled_at is not None
    assert feed not in feeds_due(db, datetime.now(timezone.utc))


def test_celery_task_is_registered_and_scheduled():
    assert "threatlens.poll_due_feeds" in celery_app.tasks
    assert celery_app.conf.beat_schedule["poll-due-feeds"]["task"] == "threatlens.poll_due_feeds"