from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import require_permission
from app.models import AuditLog

router = APIRouter(prefix="/api/v1", tags=["admin"])


@router.get("/audit-log")
def list_audit_log(
    limit: int = Query(50, ge=1, le=200),
    user=Depends(require_permission("audit.view")),
    db: Session = Depends(get_db),
):
    rows = db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit))
    return [
        {
            "id": str(r.id),
            "actor_id": str(r.actor_id) if r.actor_id else None,
            "action": r.action,
            "details": r.details,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]