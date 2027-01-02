import csv
import io
import json
import uuid
from datetime import timezone

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.database import get_db
from app.deps import require_permission
from app.models import TLP, Indicator, IndicatorType

router = APIRouter(prefix="/api/v1/export", tags=["export"])

CSV_COLUMNS = [
    "type", "value", "severity_score", "confidence", "tlp", "status",
    "first_seen", "last_seen", "expires_at",
]


@router.get("/csv")
def export_indicators_csv(
    tlp: TLP = Query(..., description="TLP level to export"),
    user=Depends(require_permission("hunts.create_export")),
    db: Session = Depends(get_db),
):
    indicators = db.scalars(
        select(Indicator).where(Indicator.tlp == tlp).order_by(
            Indicator.severity_score.desc(), Indicator.value
        )
    ).all()

    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(CSV_COLUMNS)
    for ind in indicators:
        writer.writerow([
            ind.type.value,
            ind.value,
            ind.severity_score,
            ind.confidence,
            ind.tlp.value,
            ind.status.value,
            ind.first_seen.isoformat(),
            ind.last_seen.isoformat(),
            ind.expires_at.isoformat() if ind.expires_at else "",
        ])

    write_audit(
        db,
        "export.csv",
        actor_id=user.id,
        details={"tlp": tlp.value, "rows": len(indicators)},
    )

    filename = f"threatlens-{tlp.value}-indicators.csv"
    return Response(
        content=buffer.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )

STIX_PATTERNS = {
    IndicatorType.ip: "[ipv4-addr:value = '{value}']",
    IndicatorType.domain: "[domain-name:value = '{value}']",
    IndicatorType.url: "[url:value = '{value}']",
    IndicatorType.hash_md5: "[file:hashes.MD5 = '{value}']",
    IndicatorType.hash_sha1: "[file:hashes.'SHA-1' = '{value}']",
    IndicatorType.hash_sha256: "[file:hashes.'SHA-256' = '{value}']",
    IndicatorType.email: "[email-addr:value = '{value}']",
}


def _stix_time(value):
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _stix_object(ind: Indicator) -> dict:
    created = _stix_time(ind.first_seen)
    modified = _stix_time(ind.last_seen)

    if ind.type == IndicatorType.cve:
        return {
            "type": "vulnerability",
            "spec_version": "2.1",
            "id": f"vulnerability--{ind.id}",
            "created": created,
            "modified": modified,
            "name": ind.value,
            "external_references": [
                {"source_name": "cve", "external_id": ind.value}
            ],
            "x_threatlens_tlp": ind.tlp.value,
            "x_threatlens_severity": ind.severity_score,
        }

    escaped = ind.value.replace("'", "\\'")
    pattern = STIX_PATTERNS[ind.type].format(value=escaped)
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": f"indicator--{ind.id}",
        "created": created,
        "modified": modified,
        "name": ind.value,
        "pattern": pattern,
        "pattern_type": "stix",
        "valid_from": created,
        "confidence": ind.confidence,
        "x_threatlens_tlp": ind.tlp.value,
        "x_threatlens_severity": ind.severity_score,
    }


@router.get("/stix")
def export_indicators_stix(
    tlp: TLP = Query(..., description="TLP level to export"),
    user=Depends(require_permission("hunts.create_export")),
    db: Session = Depends(get_db),
):
    indicators = db.scalars(
        select(Indicator).where(Indicator.tlp == tlp).order_by(
            Indicator.severity_score.desc(), Indicator.value
        )
    ).all()

    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "spec_version": "2.1",
        "x_threatlens_tlp": tlp.value,
        "objects": [_stix_object(ind) for ind in indicators],
    }

    write_audit(
        db,
        "export.stix",
        actor_id=user.id,
        details={"tlp": tlp.value, "objects": len(bundle["objects"])},
    )

    filename = f"threatlens-{tlp.value}-stix.json"
    return Response(
        content=json.dumps(bundle, indent=2),
        media_type="application/stix+json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )