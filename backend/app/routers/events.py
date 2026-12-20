from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.correlation import (
    EventNotFound,
    IncidentNotFound,
    NoMatches,
    correlate_events,
    find_matching_indicators,
    link_event_to_incident,
    run_correlation,
)
from app.database import get_db
from app.deps import api_error, require_permission
from app.events import EventFileError, ingest_events
from app.models import SecurityEvent

router = APIRouter(prefix="/api/v1/events", tags=["events"])


class EventOut(BaseModel):
    id: str
    source: str
    event_type: str
    observable: str | None
    occurred_at: datetime
    matched_indicators: int


class MatchOut(BaseModel):
    indicator_id: str
    value: str
    type: str
    severity_score: int
    status: str
    tlp: str


class EventMatchesOut(BaseModel):
    event: EventOut
    matches: list[MatchOut]


class LinkIncidentBody(BaseModel):
    incident_id: UUID


def _event_out(event: SecurityEvent, matched: int) -> EventOut:
    return EventOut(
        id=str(event.id), source=event.source, event_type=event.event_type,
        observable=event.observable, occurred_at=event.occurred_at,
        matched_indicators=matched,
    )


def _match_out(ind) -> MatchOut:
    return MatchOut(
        indicator_id=str(ind.id), value=ind.value, type=ind.type.value,
        severity_score=ind.severity_score, status=ind.status.value, tlp=ind.tlp.value,
    )


@router.post("/ingest")
def ingest(user=Depends(require_permission("alerts.manage")), db: Session = Depends(get_db)):
    try:
        return ingest_events(db, actor_id=user.id)
    except EventFileError:
        raise api_error(500, "event_file_invalid", "The simulated events file could not be read")


@router.post("/correlate")
def correlate(user=Depends(require_permission("alerts.manage")), db: Session = Depends(get_db)):
    return run_correlation(db, actor_id=user.id)


@router.get("", response_model=list[EventOut])
def list_events(
    event_type: str | None = None,
    source: str | None = None,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    user=Depends(require_permission("intel.search")),
    db: Session = Depends(get_db),
):
    stmt = select(SecurityEvent).order_by(SecurityEvent.occurred_at.desc(), SecurityEvent.id)
    if event_type:
        stmt = stmt.where(SecurityEvent.event_type == event_type)
    if source:
        stmt = stmt.where(SecurityEvent.source == source)
    events = list(db.scalars(stmt.limit(limit).offset(offset)))
    counts = {e.id: len(inds) for e, inds in correlate_events(db, events)}
    return [_event_out(e, counts.get(e.id, 0)) for e in events]


@router.get("/{event_id}/matches", response_model=EventMatchesOut)
def event_matches(
    event_id: UUID,
    user=Depends(require_permission("intel.search")),
    db: Session = Depends(get_db),
):
    event = db.get(SecurityEvent, event_id)
    if event is None:
        raise api_error(404, "event_not_found", "Event not found")
    matches = find_matching_indicators(db, event.observable)
    return EventMatchesOut(event=_event_out(event, len(matches)), matches=[_match_out(m) for m in matches])


@router.post("/{event_id}/link-incident")
def link_incident(
    event_id: UUID,
    body: LinkIncidentBody,
    user=Depends(require_permission("incidents.manage")),
    db: Session = Depends(get_db),
):
    try:
        return link_event_to_incident(db, event_id, body.incident_id, actor_id=user.id)
    except EventNotFound:
        raise api_error(404, "event_not_found", "Event not found")
    except IncidentNotFound:
        raise api_error(404, "incident_not_found", "Incident not found")
    except NoMatches:
        raise api_error(409, "no_matching_indicator", "Event does not match any usable indicator")