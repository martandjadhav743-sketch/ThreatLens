from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Feed, Indicator, IndicatorSource
from app.scoring import ScoreResult, SourceSignal, compute_score


def rescore_indicator(db: Session, indicator: Indicator, now: datetime | None = None) -> ScoreResult:
    """Recompute and store severity_score from current provenance. Flushes but does not commit."""
    rows = db.execute(
        select(Feed.name, IndicatorSource.confidence)
        .join(Feed, Feed.id == IndicatorSource.feed_id)
        .where(IndicatorSource.indicator_id == indicator.id)
    ).all()
    result = compute_score(
        [SourceSignal(name, confidence) for name, confidence in rows],
        indicator.last_seen,
        now=now,
    )
    indicator.severity_score = result.score
    db.flush()
    return result


def rescore_all(db: Session, now: datetime | None = None) -> int:
    count = 0
    for indicator in db.scalars(select(Indicator)):
        rescore_indicator(db, indicator, now)
        count += 1
    return count