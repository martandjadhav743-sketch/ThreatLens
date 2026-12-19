import uuid
from datetime import datetime, timezone

import pytest

from app.database import SessionLocal
from app.ingest import ingest_indicator
from app.models import Feed
from app.scoring_service import rescore_all


@pytest.fixture
def db():
    session = SessionLocal()
    yield session
    session.rollback()
    session.close()


def make_feed(db):
    feed = Feed(
        name=f"test-score-{uuid.uuid4().hex[:8]}", transport="mock_json",
        url="unused.json", schedule_minutes=60,
    )
    db.add(feed)
    db.flush()
    return feed


def unique_domain():
    return f"{uuid.uuid4().hex[:10]}.scoring-test.example"


def test_rescore_all_repairs_stale_scores(db):
    result = ingest_indicator(db, unique_domain(), make_feed(db).id, confidence=82,
                              observed_at=datetime.now(timezone.utc))
    result.indicator.severity_score = 0
    db.flush()
    assert rescore_all(db) >= 1
    assert result.indicator.severity_score == 65