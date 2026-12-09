from dataclasses import asdict
from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.database import get_db
from app.deps import api_error, require_permission
from app.feeds.runner import run_feed
from app.models import Feed

router = APIRouter(prefix="/api/v1/feeds", tags=["feeds"])


class FeedOut(BaseModel):
    id: str
    name: str
    transport: str
    schedule_minutes: int
    enabled: bool
    last_polled_at: datetime | None


class FeedUpdate(BaseModel):
    enabled: bool


def _out(feed: Feed) -> FeedOut:
    return FeedOut(
        id=str(feed.id), name=feed.name, transport=feed.transport,
        schedule_minutes=feed.schedule_minutes, enabled=feed.enabled,
        last_polled_at=feed.last_polled_at,
    )


def _get_feed(db: Session, feed_id: UUID) -> Feed:
    feed = db.get(Feed, feed_id)
    if feed is None:
        raise api_error(404, "feed_not_found", "Feed not found")
    return feed


@router.get("", response_model=list[FeedOut])
def list_feeds(user=Depends(require_permission("feeds.configure")), db: Session = Depends(get_db)):
    return [_out(f) for f in db.scalars(select(Feed).order_by(Feed.name))]


@router.patch("/{feed_id}", response_model=FeedOut)
def update_feed(
    feed_id: UUID,
    body: FeedUpdate,
    user=Depends(require_permission("feeds.configure")),
    db: Session = Depends(get_db),
):
    feed = _get_feed(db, feed_id)
    feed.enabled = body.enabled
    db.commit()
    write_audit(db, "feed.updated", actor_id=user.id, entity_type="feed",
                entity_id=str(feed_id), details={"enabled": body.enabled})
    return _out(feed)


@router.post("/{feed_id}/poll")
def poll_feed(
    feed_id: UUID,
    user=Depends(require_permission("feeds.configure")),
    db: Session = Depends(get_db),
):
    feed = _get_feed(db, feed_id)
    if not feed.enabled:
        raise api_error(409, "feed_disabled", "Feed is disabled")
    name = feed.name
    try:
        stats = run_feed(db, feed)
        db.commit()
    except (ValueError, OSError) as exc:
        db.rollback()
        write_audit(db, "feed.poll_failed", actor_id=user.id, entity_type="feed",
                    entity_id=str(feed_id), details={"error": type(exc).__name__})
        raise api_error(502, "feed_unavailable", "The feed could not be read")
    write_audit(db, "feed.polled", actor_id=user.id, entity_type="feed",
                entity_id=str(feed_id), details=asdict(stats))
    return {"feed": name, **asdict(stats)}