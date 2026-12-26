import getpass

from pydantic import EmailStr, TypeAdapter, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Role, User
from app.security import hash_password
from app.seed import ROLES, seed_roles_and_permissions

MIN_PASSWORD_LENGTH = 12
_email_adapter = TypeAdapter(EmailStr)


def create_user(db: Session, email: str, full_name: str, password: str, role_name: str) -> User:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters")
    try:
        _email_adapter.validate_python(email.strip())
    except ValidationError as exc:
        raise ValueError("Invalid email address") from exc
    role = db.scalar(select(Role).where(Role.name == role_name))
    if role is None:
        raise ValueError(f"Unknown role: {role_name}")
    email = email.strip().lower()
    if db.scalar(select(User).where(User.email == email)):
        raise ValueError("A user with this email already exists")
    user = User(email=email, full_name=full_name, hashed_password=hash_password(password), role_id=role.id)
    db.add(user)
    db.commit()
    return user


if __name__ == "__main__":
    from app.database import SessionLocal

    print("Roles:", ", ".join(ROLES))
    email = input("Email: ")
    full_name = input("Full name: ")
    role_name = input("Role [administrator]: ") or "administrator"
    password = getpass.getpass("Password (min 12 chars): ")
    with SessionLocal() as db:
        seed_roles_and_permissions(db)
        created = create_user(db, email, full_name, password, role_name)
    print(f"Created {created.email} as {role_name}")