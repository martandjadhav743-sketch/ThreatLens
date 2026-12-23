from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.alerting import ALERT_TRANSITIONS, InvalidTransition, check_transition, evaluate_rules
from app.audit import write_audit
from app.database import get_db
from app.deps import api_error, require_permission
from app.models import Alert, AlertRule, AlertStatus, IndicatorType, User
from app.realtime import publish

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])


class RuleConditions(BaseModel):
    min_severity: int | None = Field(default=None, ge=0, le=100)
    indicator_types: list[IndicatorType] | None = None


class RuleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    conditions: RuleConditions
    enabled: bool = True


class RuleEnabledBody(BaseModel):
    enabled: bool


class RuleOut(BaseModel):
    id: str
    name: str
    conditions: dict
    enabled: bool
    created_at: datetime


def _rule_out(rule: AlertRule) -> RuleOut:
    return RuleOut(
        id=str(rule.id), name=rule.name, conditions=rule.conditions or {},
        enabled=rule.enabled, created_at=rule.created_at,
    )


@router.post("/rules", response_model=RuleOut, status_code=201)
def create_rule(
    body: RuleCreate,
    user=Depends(require_permission("alerts.manage")),
    db: Session = Depends(get_db),
):
    conditions = body.conditions.model_dump(mode="json", exclude_none=True)
    if not conditions:
        raise api_error(422, "empty_conditions", "A rule needs at least one condition")
    rule = AlertRule(name=body.name, conditions=conditions, enabled=body.enabled, created_by=user.id)
    db.add(rule)
    db.commit()
    db.refresh(rule)
    write_audit(db, "alert_rule.created", actor_id=user.id, entity_type="alert_rule",
                entity_id=str(rule.id), details={"name": rule.name})
    return _rule_out(rule)


@router.get("/rules", response_model=list[RuleOut])
def list_rules(
    user=Depends(require_permission("alerts.manage")),
    db: Session = Depends(get_db),
):
    rules = db.scalars(select(AlertRule).order_by(AlertRule.created_at.desc(), AlertRule.id))
    return [_rule_out(r) for r in rules]


@router.patch("/rules/{rule_id}", response_model=RuleOut)
def set_rule_enabled(
    rule_id: UUID,
    body: RuleEnabledBody,
    user=Depends(require_permission("alerts.manage")),
    db: Session = Depends(get_db),
):
    rule = db.get(AlertRule, rule_id)
    if rule is None:
        raise api_error(404, "rule_not_found", "Alert rule not found")
    rule.enabled = body.enabled
    db.commit()
    db.refresh(rule)
    write_audit(db, "alert_rule.enabled_changed", actor_id=user.id, entity_type="alert_rule",
                entity_id=str(rule.id), details={"enabled": rule.enabled})
    return _rule_out(rule)


@router.post("/evaluate")
def evaluate(user=Depends(require_permission("alerts.manage")), db: Session = Depends(get_db)):
    return evaluate_rules(db, actor_id=user.id)


class AlertOut(BaseModel):
    id: str
    title: str
    severity: int
    status: str
    rule_id: str | None
    indicator_id: str | None
    assignee_id: str | None
    created_at: datetime


class AlertStatusBody(BaseModel):
    status: AlertStatus


class AlertAssigneeBody(BaseModel):
    assignee_id: UUID | None


def _alert_out(alert: Alert) -> AlertOut:
    return AlertOut(
        id=str(alert.id), title=alert.title, severity=alert.severity, status=alert.status.value,
        rule_id=str(alert.rule_id) if alert.rule_id else None,
        indicator_id=str(alert.indicator_id) if alert.indicator_id else None,
        assignee_id=str(alert.assignee_id) if alert.assignee_id else None,
        created_at=alert.created_at,
    )


@router.get("", response_model=list[AlertOut])
def list_alerts(
    status: AlertStatus | None = None,
    min_severity: int | None = Query(None, ge=0, le=100),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    user=Depends(require_permission("intel.search")),
    db: Session = Depends(get_db),
):
    stmt = select(Alert).order_by(Alert.severity.desc(), Alert.created_at.desc(), Alert.id)
    if status:
        stmt = stmt.where(Alert.status == status)
    if min_severity is not None:
        stmt = stmt.where(Alert.severity >= min_severity)
    return [_alert_out(a) for a in db.scalars(stmt.limit(limit).offset(offset))]


@router.patch("/{alert_id}/status", response_model=AlertOut)
def change_alert_status(
    alert_id: UUID,
    body: AlertStatusBody,
    user=Depends(require_permission("alerts.manage")),
    db: Session = Depends(get_db),
):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise api_error(404, "alert_not_found", "Alert not found")
    old = alert.status
    try:
        check_transition(ALERT_TRANSITIONS, old, body.status)
    except InvalidTransition:
        raise api_error(409, "invalid_transition", f"Cannot move alert from {old.value} to {body.status.value}")
    alert.status = body.status
    db.commit()
    db.refresh(alert)
    write_audit(db, "alert.status_changed", actor_id=user.id, entity_type="alert",
                entity_id=str(alert.id), details={"from": old.value, "to": alert.status.value})
    publish("alert.updated", alert_id, status=body.status.value)  # Phase 10
    return _alert_out(alert)


@router.patch("/{alert_id}/assignee", response_model=AlertOut)
def assign_alert(
    alert_id: UUID,
    body: AlertAssigneeBody,
    user=Depends(require_permission("alerts.manage")),
    db: Session = Depends(get_db),
):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise api_error(404, "alert_not_found", "Alert not found")
    if body.assignee_id is not None:
        assignee = db.get(User, body.assignee_id)
        if assignee is None or not assignee.is_active:
            raise api_error(404, "assignee_not_found", "Assignee not found or inactive")
    alert.assignee_id = body.assignee_id
    db.commit()
    db.refresh(alert)
    write_audit(db, "alert.assigned", actor_id=user.id, entity_type="alert",
                entity_id=str(alert.id),
                details={"assignee_id": str(body.assignee_id) if body.assignee_id else None})
    publish("alert.updated", alert_id, assignee_id=str(body.assignee_id) if body.assignee_id else None)  # Phase 10
    return _alert_out(alert)