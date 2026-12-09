from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.feeds.runner import RunStats, run_feed
from app.models import Feed


def feeds_due(db: Session, now: datetime | None = None) -> list[Feed]:
    now = now or datetime.now(timezone.utc)
    due = []
    for feed in db.scalars(select(Feed).where(Feed.enabled.is_(True)).order_by(Feed.name)):
        if feed.last_polled_at is None or feed.last_polled_at + timedelta(minutes=feed.schedule_minutes) <= now:
            due.append(feed)
    return due


def poll_due_feeds(db: Session, now: datetime | None = None) -> dict[str, RunStats | str]:
    """Poll every due feed. One failing feed never blocks the others. Does not commit."""
    results: dict[str, RunStats | str] = {}
    for feed in feeds_due(db, now):
        name = feed.name
        try:
            with db.begin_nested():
                results[name] = run_feed(db, feed)
        except (ValueError, OSError) as exc:
            results[name] = f"failed: {type(exc).__name__}"
    return results