from datetime import datetime, timezone
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field, StringConstraints
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.database import get_db
from app.deps import api_error, require_permission
from app.models import (
    TLP, AttackTechnique, Enrichment, Feed, Indicator, IndicatorAttackTechnique, IndicatorRelationship,
    IndicatorSource, IndicatorStatus, IndicatorTag, IndicatorType, Tag,
)

router = APIRouter(prefix="/api/v1/indicators", tags=["indicators"])

SORT_COLUMNS = {
    "severity_score": Indicator.severity_score,
    "confidence": Indicator.confidence,
    "first_seen": Indicator.first_seen,
    "last_seen": Indicator.last_seen,
    "value": Indicator.value,
}

class TechniqueOut(BaseModel):
    technique_id: str
    name: str
    tactic: str | None

class RelationshipOut(BaseModel):
    direction: Literal["outgoing", "incoming"]
    relation: str
    indicator_id: str
    value: str


class IndicatorSummary(BaseModel):
    id: str
    value: str
    type: str
    severity_score: int
    confidence: int
    tlp: str
    status: str
    first_seen: datetime
    last_seen: datetime
    expires_at: datetime | None


class IndicatorPage(BaseModel):
    items: list[IndicatorSummary]
    total: int
    page: int
    page_size: int


def _summary(i: Indicator) -> IndicatorSummary:
    return IndicatorSummary(
        id=str(i.id), value=i.value, type=i.type.value,
        severity_score=i.severity_score, confidence=i.confidence,
        tlp=i.tlp.value, status=i.status.value, first_seen=i.first_seen,
        last_seen=i.last_seen, expires_at=i.expires_at,
    )


@router.get("", response_model=IndicatorPage)
def list_indicators(
    type: IndicatorType | None = None,
    status: IndicatorStatus | None = None,
    tlp: TLP | None = None,
    q: str | None = Query(None, min_length=1, max_length=200),
    min_severity: int = Query(0, ge=0, le=100),
    max_severity: int = Query(100, ge=0, le=100),
    sort_by: Literal["severity_score", "confidence", "first_seen", "last_seen", "value"] = "severity_score",
    order: Literal["asc", "desc"] = "desc",
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    user=Depends(require_permission("intel.search")),
    db: Session = Depends(get_db),
):
    stmt = select(Indicator).where(
        Indicator.severity_score >= min_severity, Indicator.severity_score <= max_severity
    )
    if type is not None:
        stmt = stmt.where(Indicator.type == type)
    if status is not None:
        stmt = stmt.where(Indicator.status == status)
    if tlp is not None:
        stmt = stmt.where(Indicator.tlp == tlp)
    if q is not None:
        notes_vector = func.to_tsvector("simple", func.coalesce(Indicator.notes, ""))
        stmt = stmt.where(
            or_(
                Indicator.value.icontains(q, autoescape=True),
                notes_vector.op("@@")(func.plainto_tsquery("simple", q)),
            )
        )
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    column = SORT_COLUMNS[sort_by]
    column = column.asc() if order == "asc" else column.desc()
    stmt = stmt.order_by(column, Indicator.id).offset((page - 1) * page_size).limit(page_size)
    items = [_summary(i) for i in db.scalars(stmt)]
    return IndicatorPage(items=items, total=total, page=page, page_size=page_size)


class SourceOut(BaseModel):
    feed: str
    confidence: int
    reported_at: datetime


class EnrichmentOut(BaseModel):
    provider: str
    data: dict
    fetched_at: datetime


class IndicatorDetail(IndicatorSummary):
    notes: str | None
    sources: list[SourceOut]
    enrichments: list[EnrichmentOut]
    tags: list[str]
    attack_techniques: list[TechniqueOut]
    relationships: list[RelationshipOut]

@router.get("/{indicator_id}", response_model=IndicatorDetail)
def get_indicator(
    indicator_id: UUID,
    user=Depends(require_permission("intel.search")),
    db: Session = Depends(get_db),
):
    ind = db.get(Indicator, indicator_id)
    if ind is None:
        raise api_error(404, "indicator_not_found", "Indicator not found")
    rows = db.execute(
        select(IndicatorSource, Feed.name)
        .join(Feed, Feed.id == IndicatorSource.feed_id)
        .where(IndicatorSource.indicator_id == ind.id)
        .order_by(IndicatorSource.reported_at.desc())
    ).all()
    enrichments = db.scalars(
        select(Enrichment).where(Enrichment.indicator_id == ind.id).order_by(Enrichment.fetched_at.desc())
    )
    return IndicatorDetail(
        **_summary(ind).model_dump(),
        notes=ind.notes,
        sources=[SourceOut(feed=name, confidence=s.confidence, reported_at=s.reported_at) for s, name in rows],
        enrichments=[EnrichmentOut(provider=e.provider, data=e.data, fetched_at=e.fetched_at) for e in enrichments],
        tags=_tag_names(db, ind.id),
        attack_techniques=_techniques(db, ind.id),
        relationships=_relationships(db, ind.id),
    )


def _tag_names(db: Session, indicator_id: UUID) -> list[str]:
    stmt = (
        select(Tag.name)
        .join(IndicatorTag, IndicatorTag.tag_id == Tag.id)
        .where(IndicatorTag.indicator_id == indicator_id)
        .order_by(Tag.name)
    )
    return list(db.scalars(stmt))


class TagIn(BaseModel):
    name: str = Field(min_length=1, max_length=50, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$")


@router.post("/{indicator_id}/tags", response_model=list[str])
def add_tag(
    indicator_id: UUID,
    body: TagIn,
    user=Depends(require_permission("indicators.enrich_tag")),
    db: Session = Depends(get_db),
):
    ind = db.get(Indicator, indicator_id)
    if ind is None:
        raise api_error(404, "indicator_not_found", "Indicator not found")
    name = body.name.lower()
    tag = db.scalars(select(Tag).where(Tag.name == name)).first()
    if tag is None:
        tag = Tag(name=name)
        db.add(tag)
        db.flush()
    if db.get(IndicatorTag, (ind.id, tag.id)) is None:
        db.add(IndicatorTag(indicator_id=ind.id, tag_id=tag.id))
        db.commit()
        write_audit(db, "indicator.tagged", actor_id=user.id, entity_type="indicator",
                    entity_id=str(ind.id), details={"tag": name})
    return _tag_names(db, ind.id)

class NoteIn(BaseModel):
    note: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]


@router.post("/{indicator_id}/notes")
def add_note(
    indicator_id: UUID,
    body: NoteIn,
    user=Depends(require_permission("indicators.enrich_tag")),
    db: Session = Depends(get_db),
):
    ind = db.get(Indicator, indicator_id)
    if ind is None:
        raise api_error(404, "indicator_not_found", "Indicator not found")
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    entry = f"[{stamp}] {user.email}: {body.note}"
    ind.notes = f"{ind.notes}\n{entry}" if ind.notes else entry
    db.commit()
    write_audit(db, "indicator.note_added", actor_id=user.id, entity_type="indicator",
                entity_id=str(ind.id), details={"length": len(body.note)})
    return {"notes": ind.notes}

def _techniques(db: Session, indicator_id: UUID) -> list[TechniqueOut]:
    stmt = (
        select(AttackTechnique)
        .join(IndicatorAttackTechnique, IndicatorAttackTechnique.technique_id == AttackTechnique.id)
        .where(IndicatorAttackTechnique.indicator_id == indicator_id)
        .order_by(AttackTechnique.technique_id)
    )
    return [TechniqueOut(technique_id=t.technique_id, name=t.name, tactic=t.tactic) for t in db.scalars(stmt)]


class TechniqueIn(BaseModel):
    technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")


@router.post("/{indicator_id}/attack-techniques", response_model=list[TechniqueOut])
def map_attack_technique(
    indicator_id: UUID,
    body: TechniqueIn,
    user=Depends(require_permission("indicators.enrich_tag")),
    db: Session = Depends(get_db),
):
    ind = db.get(Indicator, indicator_id)
    if ind is None:
        raise api_error(404, "indicator_not_found", "Indicator not found")
    technique = db.scalars(select(AttackTechnique).where(AttackTechnique.technique_id == body.technique_id)).first()
    if technique is None:
        raise api_error(404, "technique_not_found", "ATT&CK technique not found in the catalog")
    if db.get(IndicatorAttackTechnique, (ind.id, technique.id)) is None:
        db.add(IndicatorAttackTechnique(indicator_id=ind.id, technique_id=technique.id))
        db.commit()
        write_audit(db, "indicator.attack_mapped", actor_id=user.id, entity_type="indicator",
                    entity_id=str(ind.id), details={"technique_id": body.technique_id})
    return _techniques(db, ind.id)

def _relationships(db: Session, indicator_id: UUID) -> list[RelationshipOut]:
    outgoing = db.execute(
        select(IndicatorRelationship.relation, Indicator.id, Indicator.value)
        .join(Indicator, Indicator.id == IndicatorRelationship.target_id)
        .where(IndicatorRelationship.source_id == indicator_id)
    ).all()
    incoming = db.execute(
        select(IndicatorRelationship.relation, Indicator.id, Indicator.value)
        .join(Indicator, Indicator.id == IndicatorRelationship.source_id)
        .where(IndicatorRelationship.target_id == indicator_id)
    ).all()
    items = [RelationshipOut(direction="outgoing", relation=r, indicator_id=str(i), value=v) for r, i, v in outgoing]
    items += [RelationshipOut(direction="incoming", relation=r, indicator_id=str(i), value=v) for r, i, v in incoming]
    return sorted(items, key=lambda x: (x.direction, x.relation, x.value))


class RelationshipIn(BaseModel):
    target_id: UUID
    relation: Literal["related-to", "resolves-to", "communicates-with", "variant-of", "derived-from"]


@router.post("/{indicator_id}/relationships", response_model=list[RelationshipOut])
def add_relationship(
    indicator_id: UUID,
    body: RelationshipIn,
    user=Depends(require_permission("indicators.enrich_tag")),
    db: Session = Depends(get_db),
):
    ind = db.get(Indicator, indicator_id)
    if ind is None:
        raise api_error(404, "indicator_not_found", "Indicator not found")
    if body.target_id == ind.id:
        raise api_error(422, "invalid_relationship", "An indicator cannot be related to itself")
    if db.get(Indicator, body.target_id) is None:
        raise api_error(404, "target_not_found", "Target indicator not found")
    existing = db.scalars(
        select(IndicatorRelationship).where(
            IndicatorRelationship.source_id == ind.id,
            IndicatorRelationship.target_id == body.target_id,
            IndicatorRelationship.relation == body.relation,
        )
    ).first()
    if existing is None:
        db.add(IndicatorRelationship(source_id=ind.id, target_id=body.target_id, relation=body.relation))
        db.commit()
        write_audit(db, "indicator.relationship_added", actor_id=user.id, entity_type="indicator",
                    entity_id=str(ind.id), details={"target_id": str(body.target_id), "relation": body.relation})
    return _relationships(db, ind.id)

class StatusIn(BaseModel):
    status: IndicatorStatus
    reason: str = Field(min_length=3, max_length=500)


class StatusOut(BaseModel):
    indicator_id: str
    previous_status: IndicatorStatus
    status: IndicatorStatus
    changed: bool


@router.patch("/{indicator_id}/status", response_model=StatusOut)
def change_status(
    indicator_id: UUID,
    body: StatusIn,
    user=Depends(require_permission("indicators.enrich_tag")),
    db: Session = Depends(get_db),
):
    ind = db.get(Indicator, indicator_id)
    if ind is None:
        raise api_error(404, "indicator_not_found", "Indicator not found")
    previous = ind.status
    changed = previous != body.status
    if changed:
        ind.status = body.status
        db.commit()
        write_audit(db, "indicator.status_changed", actor_id=user.id, entity_type="indicator",
                    entity_id=str(ind.id),
                    details={"from": previous.value, "to": body.status.value, "reason": body.reason})
    return StatusOut(indicator_id=str(ind.id), previous_status=previous, status=body.status, changed=changed)