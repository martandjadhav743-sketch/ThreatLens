import uuid

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.database import get_db
from app.models import User
from app.security import decode_token
from app.seed import permissions_for_role

bearer = HTTPBearer(auto_error=False)


def api_error(status_code: int, code: str, message: str) -> HTTPException:
    return HTTPException(status_code=status_code, detail={"error_code": code, "message": message})


def user_from_subject(db: Session, subject: str) -> User | None:
    try:
        user = db.get(User, uuid.UUID(subject))
    except ValueError:
        return None
    return user if user and user.is_active else None


def get_current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> User:
    if creds is None:
        raise api_error(401, "not_authenticated", "Missing bearer token")
    try:
        payload = decode_token(creds.credentials, "access")
    except jwt.PyJWTError:
        raise api_error(401, "invalid_token", "Invalid or expired token")
    user = user_from_subject(db, payload["sub"])
    if user is None:
        raise api_error(401, "invalid_token", "Invalid or expired token")
    return user


def require_permission(code: str):
    def checker(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> User:
        if code not in permissions_for_role(db, user.role.name):
            write_audit(db, "access.denied", actor_id=user.id, details={"required_permission": code})
            raise api_error(403, "forbidden", "You do not have permission to perform this action")
        return user

    return checker