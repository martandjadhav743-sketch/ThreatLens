from app.database import SessionLocal
from app.seed import PERMISSIONS, ROLES, permissions_for_role, seed_roles_and_permissions


def test_seed_creates_six_roles_and_is_idempotent():
    with SessionLocal() as db:
        seed_roles_and_permissions(db)
        seed_roles_and_permissions(db)
        for role in ROLES:
            assert permissions_for_role(db, role)


def test_administrator_has_every_permission():
    with SessionLocal() as db:
        seed_roles_and_permissions(db)
        assert permissions_for_role(db, "administrator") == set(PERMISSIONS)


def test_executive_is_read_only():
    with SessionLocal() as db:
        seed_roles_and_permissions(db)
        perms = permissions_for_role(db, "executive")
        assert "users.manage" not in perms
        assert "alerts.manage" not in perms
        assert "feeds.configure" not in perms


def test_only_administrator_manages_users_and_views_audit():
    with SessionLocal() as db:
        seed_roles_and_permissions(db)
        for role in ROLES:
            if role != "administrator":
                assert "users.manage" not in permissions_for_role(db, role)
                assert "audit.view" not in permissions_for_role(db, role)