import jwt
import pytest

from app import security


def test_password_is_hashed_and_verifies():
    hashed = security.hash_password("S3cure-Passw0rd!")
    assert hashed != "S3cure-Passw0rd!"
    assert hashed.startswith("$argon2")
    assert security.verify_password("S3cure-Passw0rd!", hashed)


def test_wrong_password_is_rejected():
    hashed = security.hash_password("S3cure-Passw0rd!")
    assert not security.verify_password("wrong", hashed)
    assert not security.verify_password("anything", "not-a-hash")


def test_access_token_round_trip():
    token = security.create_access_token("user-1", "soc_analyst")
    payload = security.decode_token(token, "access")
    assert payload["sub"] == "user-1"
    assert payload["role"] == "soc_analyst"


def test_refresh_token_cannot_be_used_as_access_token():
    token = security.create_refresh_token("user-1")
    with pytest.raises(jwt.InvalidTokenError):
        security.decode_token(token, "access")


def test_tampered_token_is_rejected():
    token = security.create_access_token("user-1", "admin")
    with pytest.raises(jwt.PyJWTError):
        security.decode_token(token[:-2] + "xx", "access")


def test_expired_token_is_rejected(monkeypatch):
    monkeypatch.setattr(security.settings, "jwt_access_token_expire_minutes", -1)
    token = security.create_access_token("user-1", "admin")
    with pytest.raises(jwt.ExpiredSignatureError):
        security.decode_token(token, "access")