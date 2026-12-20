from dataclasses import asdict

from celery import Celery

from app.audit import write_audit
from app.config import settings
from app.correlation import run_correlation
from app.database import SessionLocal
from app.expiry import expire_indicators
from app.feeds.runner import RunStats
from app.feeds.scheduler import poll_due_feeds

celery_app = Celery("threatlens", broker=settings.redis_url)
celery_app.conf.timezone = "UTC"
celery_app.conf.beat_schedule = {
    "poll-due-feeds": {"task": "threatlens.poll_due_feeds", "schedule": 60.0},
    "expire-indicators": {"task": "threatlens.expire_indicators", "schedule": 3600.0},
}


@celery_app.task(name="threatlens.poll_due_feeds")
def poll_due_feeds_task() -> dict:
    summary = {}
    with SessionLocal() as db:
        results = poll_due_feeds(db)
        db.commit()
        for name, outcome in results.items():
            ok = isinstance(outcome, RunStats)
            details = asdict(outcome) if ok else {"error": outcome}
            summary[name] = details
            write_audit(
                db,
                "feed.scheduled_poll" if ok else "feed.scheduled_poll_failed",
                entity_type="feed",
                entity_id=name,
                details=details,
            )
    return summary


@celery_app.task(name="threatlens.expire_indicators")
def expire_indicators_task() -> dict:
    with SessionLocal() as db:
        count = expire_indicators(db)
        if count:
            write_audit(
                db,
                "indicators.expired",
                entity_type="indicator",
                entity_id="bulk",
                details={"expired": count},
            )
        db.commit()
    return {"expired": count}



@celery_app.task(name="threatlens.correlate_events")
def correlate_events_task() -> dict:
    with SessionLocal() as db:
        return run_correlation(db)