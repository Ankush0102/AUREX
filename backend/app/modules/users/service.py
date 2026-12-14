import uuid

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.security import hash_password, verify_password
from app.models.user import User


def create_user(
    db: Session,
    email: str,
    display_name: str,
    password: str,
) -> User:
    """Create a new user with a securely hashed password."""

    user = User(
        email=email.strip().lower(),
        display_name=display_name.strip(),
        password_hash=hash_password(password),
    )

    try:
        db.add(user)
        db.commit()
        db.refresh(user)
        return user

    except IntegrityError as exc:
        db.rollback()
        raise ValueError("A user with this email already exists.") from exc


def get_user_by_id(
    db: Session,
    user_id: uuid.UUID,
) -> User | None:
    """Retrieve a user by their UUID."""

    statement = select(User).where(User.id == user_id)
    return db.scalar(statement)


def get_user_by_email(
    db: Session,
    email: str,
) -> User | None:
    """Retrieve a user by email address."""

    normalized_email = email.strip().lower()

    statement = select(User).where(User.email == normalized_email)
    return db.scalar(statement)


""


def authenticate_user(
    db: Session,
    email: str,
    password: str,
) -> User | None:
    """Authenticate a user using email and password."""

    user = get_user_by_email(db, email)

    if user is None:
        return None

    if not user.is_active:
        return None

    if not verify_password(password, user.password_hash):
        return None

    return user
