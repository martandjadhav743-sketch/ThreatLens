from app.audit import write_audit
from app.database import SessionLocal
from app.scoring import SCORING_VERSION
from app.scoring_service import rescore_all

if __name__ == "__main__":
    with SessionLocal() as db:
        count = rescore_all(db)
        write_audit(
            db, "indicators.rescored", entity_type="indicator", entity_id="all",
            details={"count": count, "scoring_version": SCORING_VERSION},
        )
    print(f"Rescored {count} indicators with scoring model v{SCORING_VERSION}.")