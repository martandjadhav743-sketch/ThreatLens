import pytest
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError

from app.database import Base, SessionLocal, engine
import app.models as models

EXPECTED_TABLES = {
    "roles", "permissions", "role_permissions", "users", "feeds", "indicators",
    "indicator_sources", "enrichments", "indicator_relationships", "tags",
    "indicator_tags", "attack_techniques", "indicator_attack_techniques",
    "alert_rules", "alerts", "incidents", "incident_indicators", "incident_alerts",
    "incident_timeline", "security_events", "reports", "audit_log",
}


def test_models_define_all_prd_tables():
    assert set(Base.metadata.tables) == EXPECTED_TABLES


def test_database_connection():
    with engine.connect() as conn:
        assert conn.execute(text("SELECT 1")).scalar() == 1


def test_migration_created_all_tables():
    existing = set(inspect(engine).get_table_names())
    assert EXPECTED_TABLES <= existing
    assert "alembic_version" in existing


def test_indicator_type_value_is_unique():
    session = SessionLocal()
    try:
        session.add(models.Indicator(value="185.220.101.4", type=models.IndicatorType.ip))
        session.flush()
        session.add(models.Indicator(value="185.220.101.4", type=models.IndicatorType.ip))
        with pytest.raises(IntegrityError):
            session.flush()
    finally:
        session.rollback()
        session.close()