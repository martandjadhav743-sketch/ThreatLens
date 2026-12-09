from datetime import datetime, timedelta, timezone

import jwt
from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.config import settings
from app.database import get_db
from app.deps import api_error, get_current_user, user_from_subject
from app.models import User
from app.schemas import LoginRequest, RefreshRequest, TokenResponse, UserOut
from app.security import (
    create_access_token, create_refresh_token, decode_token, hash_password, verify_password,
)
from app.seed import permissions_for_role

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

_DUMMY_HASH = hash_password("dummy-password-for-timing")


def _invalid() -> Exception:
    return api_error(401, "invalid_credentials", "Invalid email or password")


def _tokens(user: User) -> TokenResponse:
    return TokenResponse(
        access_token=create_access_token(str(user.id), user.role.name),
        refresh_token=create_refresh_token(str(user.id)),
    )


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, db: Session = Depends(get_db)):
    email = body.email.lower()
    now = datetime.now(timezone.utc)
    user = db.scalar(select(User).where(User.email == email))

    if user is None:
        verify_password(body.password, _DUMMY_HASH)
        write_audit(db, "auth.login_failed", details={"email": email, "reason": "unknown_user"})
        raise _invalid()

    if user.locked_until and user.locked_until > now:
        write_audit(db, "auth.login_blocked", actor_id=user.id, details={"reason": "account_locked"})
        raise api_error(429, "account_locked", "Account temporarily locked. Try again later.")

    if not user.is_active or not verify_password(body.password, user.hashed_password):
        user.failed_login_attempts += 1
        action = "auth.login_failed"
        if user.failed_login_attempts >= settings.max_failed_logins:
            user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
            user.failed_login_attempts = 0
            action = "auth.account_locked"
        db.commit()
        write_audit(db, action, actor_id=user.id, details={"email": email})
        raise _invalid()

    user.failed_login_attempts = 0
    user.locked_until = None
    db.commit()
    write_audit(db, "auth.login_success", actor_id=user.id)
    return _tokens(user)


@router.post("/refresh", response_model=TokenResponse)
def refresh(body: RefreshRequest, db: Session = Depends(get_db)):
    try:
        payload = decode_token(body.refresh_token, "refresh")
    except jwt.PyJWTError:
        raise api_error(401, "invalid_token", "Invalid or expired token")
    user = user_from_subject(db, payload["sub"])
    if user is None:
        raise api_error(401, "invalid_token", "Invalid or expired token")
    write_audit(db, "auth.token_refreshed", actor_id=user.id)
    return _tokens(user)


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return UserOut(
        id=str(user.id),
        email=user.email,
        full_name=user.full_name,
        role=user.role.name,
        permissions=sorted(permissions_for_role(db, user.role.name)),
    )