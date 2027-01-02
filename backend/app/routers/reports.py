from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel, StringConstraints
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.database import get_db
from app.deps import require_permission
from app.models import Report, TLP, Indicator

router = APIRouter(prefix="/api/v1/reports", tags=["reports"])


class ReportIn(BaseModel):
    title: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255)
    ]
    tlp: TLP


@router.post("", status_code=201)
def generate_report(
    body: ReportIn,
    user=Depends(require_permission("reports.generate")),
    db: Session = Depends(get_db),
):
    indicators = db.scalars(
        select(Indicator).where(Indicator.tlp == body.tlp)
    ).all()

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    type_counts: dict[str, int] = {}
    status_counts: dict[str, int] = {}

    for ind in indicators:
        if ind.severity_score >= 80:
            severity_counts["critical"] += 1
        elif ind.severity_score >= 60:
            severity_counts["high"] += 1
        elif ind.severity_score >= 40:
            severity_counts["medium"] += 1
        else:
            severity_counts["low"] += 1

        type_counts[ind.type.value] = type_counts.get(ind.type.value, 0) + 1
        status_counts[ind.status.value] = status_counts.get(ind.status.value, 0) + 1

    ordered = sorted(indicators, key=lambda ind: (-ind.severity_score, ind.value))
    top_indicators = [
        {
            "id": str(ind.id),
            "value": ind.value,
            "type": ind.type.value,
            "severity_score": ind.severity_score,
            "confidence": ind.confidence,
            "tlp": ind.tlp.value,
        }
        for ind in ordered[:5]
    ]

    generated_at = datetime.now(timezone.utc)
    summary = {
        "title": body.title,
        "tlp": body.tlp.value,
        "generated_at": generated_at.isoformat(),
        "total_indicators": len(indicators),
        "severity_counts": severity_counts,
        "type_counts": type_counts,
        "status_counts": status_counts,
        "top_indicators": top_indicators,
    }

    report = Report(
        title=body.title,
        report_type="threat_summary",
        storage_ref=f"inline:tlp:{body.tlp.value}",
        generated_by=user.id,
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    write_audit(
        db,
        "report.generated",
        actor_id=user.id,
        entity_type="report",
        entity_id=str(report.id),
        details={"tlp": body.tlp.value, "indicators": len(indicators)},
    )

    return {
        "report_id": str(report.id),
        "title": report.title,
        "report_type": report.report_type,
        "created_at": report.created_at.isoformat(),
        "summary": summary,
    }