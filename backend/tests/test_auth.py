import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from app.config import settings
from app.create_user import create_user
from app.database import SessionLocal
from app.main import app
from app.models import AuditLog, User
from app.seed import seed_roles_and_permissions

PASSWORD = "Test-Passw0rd-123!"
client = TestClient(app)


@pytest.fixture
def make_user():
    created = []

    def _make(role: str) -> str:
        email = f"test-{uuid.uuid4().hex[:10]}@threatlens-test.com"
        with SessionLocal() as db:
            seed_roles_and_permissions(db)
            user = create_user(db, email, "Test User", PASSWORD, role)
            created.append(user.id)
        return email

    yield _make

    with SessionLocal() as db:
        db.execute(delete(AuditLog).where(AuditLog.actor_id.in_(created)))
        db.execute(delete(User).where(User.id.in_(created)))
        db.commit()


def login(email: str, password: str = PASSWORD):
    return client.post("/api/v1/auth/login", json={"email": email, "password": password})


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def error_code(response) -> str:
    return response.json()["detail"]["error_code"]


def test_login_success_returns_tokens(make_user):
    response = login(make_user("soc_analyst"))
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["access_token"] and body["refresh_token"]


def test_wrong_password_is_rejected(make_user):
    response = login(make_user("soc_analyst"), "wrong-password-123")
    assert response.status_code == 401
    assert error_code(response) == "invalid_credentials"


def test_unknown_user_gets_same_error_as_wrong_password(make_user):
    unknown = login("nobody@threatlens-test.com")
    known = login(make_user("soc_analyst"), "wrong-password-123")
    assert unknown.status_code == known.status_code == 401
    assert error_code(unknown) == error_code(known)


def test_me_requires_token():
    response = client.get("/api/v1/auth/me")
    assert response.status_code == 401
    assert error_code(response) == "not_authenticated"


def test_me_returns_role_and_permissions(make_user):
    token = login(make_user("executive")).json()["access_token"]
    body = client.get("/api/v1/auth/me", headers=bearer(token)).json()
    assert body["role"] == "executive"
    assert body["permissions"] == ["dashboards.view", "reports.generate"]


def test_refresh_token_cannot_access_protected_routes(make_user):
    tokens = login(make_user("soc_analyst")).json()
    response = client.get("/api/v1/auth/me", headers=bearer(tokens["refresh_token"]))
    assert response.status_code == 401


def test_refresh_issues_new_access_token(make_user):
    tokens = login(make_user("soc_analyst")).json()
    response = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert response.status_code == 200
    new_access = response.json()["access_token"]
    assert client.get("/api/v1/auth/me", headers=bearer(new_access)).status_code == 200


def test_account_locks_after_repeated_failures(make_user):
    email = make_user("soc_analyst")
    for _ in range(settings.max_failed_logins):
        assert login(email, "wrong-password-123").status_code == 401
    locked = login(email)
    assert locked.status_code == 429
    assert error_code(locked) == "account_locked"


def test_administrator_can_read_audit_log(make_user):
    token = login(make_user("administrator")).json()["access_token"]
    response = client.get("/api/v1/audit-log", headers=bearer(token))
    assert response.status_code == 200
    assert isinstance(response.json(), list)


@pytest.mark.parametrize("role", ["soc_analyst", "executive", "security_engineer"])
def test_non_admin_roles_cannot_read_audit_log(make_user, role):
    email = make_user(role)
    token = login(email).json()["access_token"]
    response = client.get("/api/v1/audit-log", headers=bearer(token))
    assert response.status_code == 403
    assert error_code(response) == "forbidden"
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email))
        denied = db.scalars(
            select(AuditLog).where(AuditLog.actor_id == user.id, AuditLog.action == "access.denied")
        ).all()
        assert len(denied) == 1