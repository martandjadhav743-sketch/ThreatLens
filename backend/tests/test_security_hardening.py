import pytest
from pydantic import ValidationError

from app.config import Settings


def test_security_headers_are_present(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["permissions-policy"] == (
        "camera=(), microphone=(), geolocation=()"
    )
    assert response.headers["content-security-policy"] == (
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    )


def test_production_rejects_placeholder_jwt_secret():
    with pytest.raises(ValidationError):
        Settings(
            environment="production",
            jwt_secret_key="change-this-to-a-long-random-secret",
        )


def test_production_rejects_short_jwt_secret():
    with pytest.raises(ValidationError):
        Settings(environment="production", jwt_secret_key="too-short")


def test_production_accepts_long_custom_jwt_secret():
    configured = Settings(
        environment="production",
        jwt_secret_key="a-secure-random-production-secret-with-32-chars",
    )

    assert configured.environment == "production"