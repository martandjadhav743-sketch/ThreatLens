import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.models import (
    Incident,
    IncidentIndicator,
    IncidentTimeline,
    Indicator,
    IndicatorStatus,
    SecurityEvent,
)

MATCHABLE_STATUSES = (IndicatorStatus.active, IndicatorStatus.under_review)


class EventNotFound(LookupError):
    pass


class IncidentNotFound(LookupError):
    pass


class NoMatches(ValueError):
    pass


def find_matching_indicators(db: Session, observable: str | None) -> list[Indicator]:
    if not observable:
        return []
    return list(
        db.scalars(
            select(Indicator).where(
                Indicator.value == observable,
                Indicator.status.in_(MATCHABLE_STATUSES),
            )
        )
    )


def correlate_events(db: Session, events: list[SecurityEvent] | None = None):
    if events is None:
        events = list(db.scalars(select(SecurityEvent).order_by(SecurityEvent.occurred_at)))
    observables = {e.observable for e in events if e.observable}
    if not observables:
        return []
    by_value: dict[str, list[Indicator]] = {}
    for ind in db.scalars(
        select(Indicator).where(
            Indicator.value.in_(observables),
            Indicator.status.in_(MATCHABLE_STATUSES),
        )
    ):
        by_value.setdefault(ind.value, []).append(ind)
    return [(e, by_value[e.observable]) for e in events if e.observable in by_value]


def run_correlation(db: Session, actor_id=None) -> dict:
    events = list(db.scalars(select(SecurityEvent)))
    matched = correlate_events(db, events)
    stats = {
        "events_checked": len(events),
        "events_matched": len(matched),
        "indicator_matches": sum(len(inds) for _, inds in matched),
    }
    write_audit(db, "events.correlated", actor_id=actor_id, entity_type="security_event", details=stats)
    return stats


def link_event_to_incident(db: Session, event_id: uuid.UUID, incident_id: uuid.UUID, actor_id=None) -> dict:
    event = db.get(SecurityEvent, event_id)
    if event is None:
        raise EventNotFound(str(event_id))
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise IncidentNotFound(str(incident_id))
    matches = find_matching_indicators(db, event.observable)
    if not matches:
        raise NoMatches("Event does not match any usable indicator")
    already = set(
        db.scalars(
            select(IncidentIndicator.indicator_id).where(IncidentIndicator.incident_id == incident_id)
        )
    )
    new = [m for m in matches if m.id not in already]
    for ind in new:
        db.add(IncidentIndicator(incident_id=incident_id, indicator_id=ind.id))
    if new:
        values = ", ".join(i.value for i in new)
        db.add(
            IncidentTimeline(
                incident_id=incident_id,
                event_type="event_linked",
                description=(
                    f"Simulated event '{event.event_type}' from {event.source} "
                    f"matched {len(new)} indicator(s): {values}"
                ),
                actor_id=actor_id,
            )
        )
    db.flush()
    write_audit(
        db,
        "incidents.event_linked",
        actor_id=actor_id,
        entity_type="incident",
        entity_id=str(incident_id),
        details={"event_id": str(event_id), "newly_linked": len(new), "already_linked": len(matches) - len(new)},
    )
    return {"matched": len(matches), "newly_linked": len(new)}