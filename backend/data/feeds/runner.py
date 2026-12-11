from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.orm import Session

from app.feeds.parsers import PARSERS, RawRecord
from app.ingest import ingest_indicator
from app.models import Feed
from app.normalize import InvalidIndicator

DATA_DIR = (Path(__file__).resolve().parents[2] / "data" / "feeds").resolve()
DEFAULT_CONFIDENCE = 50


@dataclass
class RunStats:
    received: int = 0
    created: int = 0
    deduplicated: int = 0
    invalid: int = 0


def load_records(feed: Feed) -> list[RawRecord]:
    parser = PARSERS.get(feed.transport)
    if parser is None:
        raise ValueError(f"Unsupported transport: {feed.transport}")
    path = (DATA_DIR / (feed.url or "")).resolve()
    if DATA_DIR not in path.parents:
        raise ValueError("Feed path must stay inside the feed data directory")
    return parser(path.read_text(encoding="utf-8"))


def ingest_records(db: Session, feed: Feed, records: list[RawRecord]) -> RunStats:
    """Ingest records one by one so a bad record never aborts the run. Does not commit."""
    stats = RunStats(received=len(records))
    for record in records:
        confidence = record.confidence if record.confidence is not None else DEFAULT_CONFIDENCE
        try:
            with db.begin_nested():
                result = ingest_indicator(
                    db, record.value, feed.id, confidence=confidence, observed_at=record.observed_at
                )
        except (InvalidIndicator, ValueError):
            stats.invalid += 1
            continue
        if result.created:
            stats.created += 1
        else:
            stats.deduplicated += 1
    feed.last_polled_at = datetime.now(timezone.utc)
    db.flush()
    return stats


def run_feed(db: Session, feed: Feed) -> RunStats:
    return ingest_records(db, feed, load_records(feed))