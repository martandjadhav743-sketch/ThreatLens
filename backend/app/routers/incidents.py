from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.alerting import INCIDENT_TRANSITIONS, InvalidTransition, check_transition
from app.audit import write_audit
from app.database import get_db
from app.deps import api_error, require_permission
from app.models import Incident, IncidentStatus, IncidentTimeline, User
from app.realtime import publish

router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"])


class IncidentCreate(BaseModel):
    title: str = Field(min_length=1, max_length=150)
    description: str | None = Field(default=None, max_length=2000)
    lead_id: UUID | None = None


class IncidentStatusBody(BaseModel):
    status: IncidentStatus


class NoteBody(BaseModel):
    text: str = Field(min_length=1, max_length=2000)


class TimelineOut(BaseModel):
    id: str
    event_type: str
    description: str
    actor_id: str | None
    occurred_at: datetime


class IncidentOut(BaseModel):
    id: str
    title: str
    description: str | None
    status: str
    lead_id: str | None
    created_at: datetime


class IncidentDetail(IncidentOut):
    timeline: list[TimelineOut]


def _incident_out(inc: Incident) -> IncidentOut:
    return IncidentOut(
        id=str(inc.id), title=inc.title, description=inc.description, status=inc.status.value,
        lead_id=str(inc.lead_id) if inc.lead_id else None, created_at=inc.created_at,
    )


def _timeline_out(entry: IncidentTimeline) -> TimelineOut:
    return TimelineOut(
        id=str(entry.id), event_type=entry.event_type, description=entry.description,
        actor_id=str(entry.actor_id) if entry.actor_id else None, occurred_at=entry.occurred_at,
    )


def _get_incident(db: Session, incident_id: UUID) -> Incident:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise api_error(404, "incident_not_found", "Incident not found")
    return incident


def _detail(db: Session, inc: Incident) -> IncidentDetail:
    entries = db.scalars(
        select(IncidentTimeline)
        .where(IncidentTimeline.incident_id == inc.id)
        .order_by(IncidentTimeline.occurred_at, IncidentTimeline.id)
    )
    return IncidentDetail(**_incident_out(inc).model_dump(), timeline=[_timeline_out(e) for e in entries])


@router.post("", response_model=IncidentOut, status_code=201)
def create_incident(
    body: IncidentCreate,
    user=Depends(require_permission("incidents.manage")),
    db: Session = Depends(get_db),
):
    if body.lead_id is not None:
        lead = db.get(User, body.lead_id)
        if lead is None or not lead.is_active:
            raise api_error(404, "lead_not_found", "Lead not found or inactive")
    incident = Incident(title=body.title, description=body.description, lead_id=body.lead_id)
    db.add(incident)
    db.flush()
    db.add(IncidentTimeline(
        incident_id=incident.id, event_type="incident_created",
        description="Incident created", actor_id=user.id,
    ))
    db.commit()
    db.refresh(incident)
    write_audit(db, "incident.created", actor_id=user.id, entity_type="incident",
                entity_id=str(incident.id), details={"title": incident.title})
    publish("incident.created", incident.id, status=incident.status.value)  # Phase 10
    return _incident_out(incident)


@router.get("", response_model=list[IncidentOut])
def list_incidents(
    status: IncidentStatus | None = None,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    user=Depends(require_permission("intel.search")),
    db: Session = Depends(get_db),
):
    stmt = select(Incident).order_by(Incident.created_at.desc(), Incident.id)
    if status:
        stmt = stmt.where(Incident.status == status)
    return [_incident_out(i) for i in db.scalars(stmt.limit(limit).offset(offset))]


@router.get("/{incident_id}", response_model=IncidentDetail)
def incident_detail(
    incident_id: UUID,
    user=Depends(require_permission("intel.search")),
    db: Session = Depends(get_db),
):
    return _detail(db, _get_incident(db, incident_id))


@router.patch("/{incident_id}/status", response_model=IncidentOut)
def change_incident_status(
    incident_id: UUID,
    body: IncidentStatusBody,
    user=Depends(require_permission("incidents.manage")),
    db: Session = Depends(get_db),
):
    incident = _get_incident(db, incident_id)
    old = incident.status
    try:
        check_transition(INCIDENT_TRANSITIONS, old, body.status)
    except InvalidTransition:
        raise api_error(409, "invalid_transition", f"Cannot move incident from {old.value} to {body.status.value}")
    incident.status = body.status
    db.add(IncidentTimeline(
        incident_id=incident.id, event_type="status_changed",
        description=f"Status changed from {old.value} to {body.status.value}", actor_id=user.id,
    ))
    db.commit()
    db.refresh(incident)
    write_audit(db, "incident.status_changed", actor_id=user.id, entity_type="incident",
                entity_id=str(incident.id), details={"from": old.value, "to": incident.status.value})
    publish("incident.updated", incident_id, status=incident.status.value)  # Phase 10
    return _incident_out(incident)


@router.post("/{incident_id}/timeline", response_model=TimelineOut, status_code=201)
def add_note(
    incident_id: UUID,
    body: NoteBody,
    user=Depends(require_permission("incidents.manage")),
    db: Session = Depends(get_db),
):
    incident = _get_incident(db, incident_id)
    entry = IncidentTimeline(
        incident_id=incident.id, event_type="note_added", description=body.text, actor_id=user.id,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    write_audit(db, "incident.note_added", actor_id=user.id, entity_type="incident",
                entity_id=str(incident.id))
    return _timeline_out(entry)