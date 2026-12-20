import json
from datetime import datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.models import SecurityEvent
from app.normalize import InvalidIndicator, normalize_indicator

EVENTS_DIR = (Path(__file__).resolve().parents[1] / "data" / "events").resolve()
DEFAULT_FILE = "mock_security_events.json"


class EventFileError(ValueError):
    pass


def load_events(filename: str = DEFAULT_FILE) -> list[dict]:
    path = (EVENTS_DIR / filename).resolve()
    if not path.is_relative_to(EVENTS_DIR):
        raise EventFileError("Event file must be inside the events data folder")
    if not path.is_file():
        raise EventFileError("Event file not found")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise EventFileError("Event file is not valid JSON") from exc
    events = data.get("events") if isinstance(data, dict) else None
    if not isinstance(events, list):
        raise EventFileError("Event file must contain an 'events' list")
    return events


def _clean_observable(value) -> str | None:
    if not value or not isinstance(value, str):
        return None
    try:
        return normalize_indicator(value).value
    except InvalidIndicator:
        return value.strip()


def ingest_events(db: Session, filename: str = DEFAULT_FILE, actor_id=None) -> dict:
    stats = {"created": 0, "duplicates": 0, "invalid": 0}
    for item in load_events(filename):
        try:
            source = str(item["source"])[:100]
            event_type = str(item["event_type"])[:100]
            occurred_at = datetime.fromisoformat(item["occurred_at"])
        except (KeyError, TypeError, ValueError):
            stats["invalid"] += 1
            continue
        observable = _clean_observable(item.get("observable"))
        raw = item.get("raw") if isinstance(item.get("raw"), dict) else {}
        exists = db.scalar(
            select(SecurityEvent.id).where(
                SecurityEvent.source == source,
                SecurityEvent.event_type == event_type,
                SecurityEvent.observable == observable
                if observable is not None
                else SecurityEvent.observable.is_(None),
                SecurityEvent.occurred_at == occurred_at,
            )
        )
        if exists:
            stats["duplicates"] += 1
            continue
        db.add(
            SecurityEvent(
                source=source,
                event_type=event_type,
                observable=observable,
                raw=raw,
                occurred_at=occurred_at,
            )
        )
        stats["created"] += 1
    db.flush()
    write_audit(
        db,
        "events.ingested",
        actor_id=actor_id,
        entity_type="security_event",
        details={"file": filename, **stats},
    )
    return stats