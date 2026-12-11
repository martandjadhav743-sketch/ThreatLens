from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.expiry import compute_expires_at
from app.models import TLP, Indicator, IndicatorSource, IndicatorStatus, IndicatorType
from app.normalize import NormalizedIndicator, normalize_indicator


@dataclass
class IngestResult:
    indicator: Indicator
    created: bool
    source_added: bool


def _find(db: Session, n: NormalizedIndicator) -> Indicator | None:
    return db.scalar(select(Indicator).where(Indicator.type == n.type, Indicator.value == n.value))


def ingest_indicator(
    db: Session,
    raw_value: str,
    feed_id: UUID,
    confidence: int = 50,
    declared_type: IndicatorType | None = None,
    tlp: TLP | None = None,
    observed_at: datetime | None = None,
) -> IngestResult:
    """Normalise, deduplicate and record provenance. Flushes but does not commit."""
    if not 0 <= confidence <= 100:
        raise ValueError("confidence must be between 0 and 100")
    observed = observed_at or datetime.now(timezone.utc)
    if observed.tzinfo is None:
        observed = observed.replace(tzinfo=timezone.utc)

    n = normalize_indicator(raw_value, declared_type)
    indicator = _find(db, n)
    created = False

    if indicator is None:
        try:
            with db.begin_nested():
                indicator = Indicator(
                    value=n.value, type=n.type, confidence=confidence,
                    tlp=tlp or TLP.amber, first_seen=observed, last_seen=observed,
                )
                db.add(indicator)
        except IntegrityError:
            indicator = _find(db, n)  # another worker inserted it first
        else:
            created = True

    if not created:
        if observed > indicator.last_seen:
            indicator.last_seen = observed
        if observed < indicator.first_seen:
            indicator.first_seen = observed

    source = db.scalar(
        select(IndicatorSource).where(
            IndicatorSource.indicator_id == indicator.id, IndicatorSource.feed_id == feed_id
        )
    )
    source_added = source is None
    if source is None:
        db.add(IndicatorSource(indicator_id=indicator.id, feed_id=feed_id, confidence=confidence, reported_at=observed))
    else:
        source.confidence = confidence
        source.reported_at = observed
    db.flush()

    indicator.confidence = db.scalar(
        select(func.max(IndicatorSource.confidence)).where(IndicatorSource.indicator_id == indicator.id)
    )
    db.flush()

    indicator.expires_at = compute_expires_at(indicator.type, indicator.last_seen)
    if indicator.status == IndicatorStatus.expired:
        indicator.status = IndicatorStatus.active
    db.flush()

    return IngestResult(indicator, created, source_added)