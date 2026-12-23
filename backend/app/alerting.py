from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.realtime import publish
from app.models import (
    Alert,
    AlertRule,
    AlertStatus,
    IncidentStatus,
    Indicator,
    IndicatorStatus,
    IndicatorType,
)


class InvalidTransition(ValueError):
    pass


ALERT_TRANSITIONS = {
    AlertStatus.new: {AlertStatus.acknowledged},
    AlertStatus.acknowledged: {AlertStatus.in_progress},
    AlertStatus.in_progress: {AlertStatus.resolved},
    AlertStatus.resolved: {AlertStatus.closed, AlertStatus.in_progress},
    AlertStatus.closed: set(),
}

INCIDENT_TRANSITIONS = {
    IncidentStatus.open: {IncidentStatus.contained},
    IncidentStatus.contained: {IncidentStatus.closed},
    IncidentStatus.closed: set(),
}


def can_transition(table: dict, current, target) -> bool:
    return target in table.get(current, set())


def check_transition(table: dict, current, target) -> None:
    if not can_transition(table, current, target):
        raise InvalidTransition(f"{current.value} -> {target.value}")

OPEN_ALERT_STATUSES = (AlertStatus.new, AlertStatus.acknowledged, AlertStatus.in_progress)


def matching_indicators(db: Session, conditions: dict) -> list[Indicator]:
    stmt = select(Indicator).where(Indicator.status == IndicatorStatus.active)
    min_severity = conditions.get("min_severity")
    if min_severity is not None:
        stmt = stmt.where(Indicator.severity_score >= int(min_severity))
    types = conditions.get("indicator_types")
    if types:
        stmt = stmt.where(Indicator.type.in_([IndicatorType(t) for t in types]))
    return list(db.scalars(stmt.order_by(Indicator.severity_score.desc(), Indicator.id)))


def evaluate_rules(db: Session, actor_id=None) -> dict:
    rules = list(db.scalars(select(AlertRule).where(AlertRule.enabled.is_(True))))
    created = 0
    skipped = 0
    new_alerts = []
    for rule in rules:
        for ind in matching_indicators(db, rule.conditions or {}):
            existing = db.scalar(
                select(Alert.id)
                .where(
                    Alert.rule_id == rule.id,
                    Alert.indicator_id == ind.id,
                    Alert.status.in_(OPEN_ALERT_STATUSES),
                )
                .limit(1)
            )
            if existing:
                skipped += 1
                continue
            title = f"{rule.name}: {ind.type.value} {ind.value[:150]}"
            alert = Alert(title=title, severity=ind.severity_score, rule_id=rule.id, indicator_id=ind.id)
            db.add(alert)
            new_alerts.append(alert)
            created += 1
    db.flush()
    summaries = [(str(a.id), a.severity) for a in new_alerts]
    stats = {"rules_evaluated": len(rules), "alerts_created": created, "skipped_existing": skipped}
    write_audit(db, "alerts.evaluated", actor_id=actor_id, entity_type="alert", details=stats)
    for alert_id, severity in summaries:
        publish("alert.created", alert_id, severity=severity, status="new")
    return stats