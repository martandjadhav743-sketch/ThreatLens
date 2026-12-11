import os
import uuid

TEST_DATABASE_URL = os.environ.get(
    "TEST_DATABASE_URL",
    "postgresql+psycopg://threatlens:threatlens@localhost:5432/threatlens_test",
)
os.environ["DATABASE_URL"] = TEST_DATABASE_URL  # must happen before any app import

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import app.models  # noqa: E402,F401  (registers all tables)
from app.create_user import create_user  # noqa: E402
from app.database import Base, SessionLocal, engine  # noqa: E402
from app.main import app as fastapi_app  # noqa: E402
from app.seed import seed_roles_and_permissions  # noqa: E402

PASSWORD = "Test-Passw0rd-123!"


@pytest.fixture(scope="session", autouse=True)
def _test_database():
    name = engine.url.database or ""
    if not name.endswith("_test"):
        pytest.exit(f"Refusing to run: tests are pointed at '{name}', not a *_test database.", returncode=2)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield


@pytest.fixture
def client():
    return TestClient(fastapi_app)


@pytest.fixture
def make_user():
    def _make(role: str) -> str:
        email = f"test-{uuid.uuid4().hex[:10]}@threatlens-test.com"
        with SessionLocal() as db:
            seed_roles_and_permissions(db)
            create_user(db, email, "Test User", PASSWORD, role)
        return email

    return _make


@pytest.fixture
def headers_for(client, make_user):
    def _headers(role: str) -> dict:
        email = make_user(role)
        token = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD}).json()["access_token"]
        return {"Authorization": f"Bearer {token}"}

    return _headers