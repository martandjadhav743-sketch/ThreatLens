from datetime import datetime, timedelta, timezone

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.models import Indicator, IndicatorStatus, IndicatorType

TTL_DAYS: dict[IndicatorType, int | None] = {
    IndicatorType.ip: 30,
    IndicatorType.domain: 90,
    IndicatorType.url: 90,
    IndicatorType.email: 180,
    IndicatorType.hash_md5: 365,
    IndicatorType.hash_sha1: 365,
    IndicatorType.hash_sha256: 365,
    IndicatorType.cve: None,
}


def compute_expires_at(indicator_type: IndicatorType, last_seen: datetime) -> datetime | None:
    days = TTL_DAYS.get(indicator_type)
    if days is None:
        return None
    return last_seen + timedelta(days=days)


def expire_indicators(db: Session, now: datetime | None = None) -> int:
    """Mark past-due active indicators as expired. Never deletes. Flushes, does not commit."""
    now = now or datetime.now(timezone.utc)
    result = db.execute(
        update(Indicator)
        .where(
            Indicator.status == IndicatorStatus.active,
            Indicator.expires_at.is_not(None),
            Indicator.expires_at <= now,
        )
        .values(status=IndicatorStatus.expired)
    )
    db.flush()
    return result.rowcount