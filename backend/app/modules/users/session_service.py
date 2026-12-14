import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.security import (
    generate_refresh_token,
    hash_refresh_token,
)
from app.models.session import UserSession
from app.models.user import User

REFRESH_TOKEN_EXPIRE_DAYS = 30


def create_user_session(
    db: Session,
    user_id: uuid.UUID,
) -> tuple[UserSession, str]:
    """Create a user session and return the raw refresh token."""

    raw_token = generate_refresh_token()
    session_id = uuid.uuid4()

    session = UserSession(
        id=session_id,
        user_id=user_id,
        family_id=session_id,
        token_hash=hash_refresh_token(raw_token),
        expires_at=(datetime.now(UTC) + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)),
    )

    db.add(session)
    db.commit()
    db.refresh(session)

    return session, raw_token


def get_active_session(
    db: Session,
    raw_token: str,
) -> UserSession | None:
    """Find an active session using its refresh token."""

    token_hash = hash_refresh_token(raw_token)

    statement = select(UserSession).where(UserSession.token_hash == token_hash)

    session = db.scalar(statement)

    if session is None:
        return None

    now = datetime.now(UTC)

    if session.revoked_at is not None:
        return None

    if session.expires_at <= now:
        return None

    return session


def rotate_refresh_token(
    db: Session,
    raw_token: str,
) -> tuple[UserSession, str] | None:
    """Rotate a refresh token atomically.

    Returns the replacement session and raw refresh token.
    Returns None for invalid, expired, or reused tokens.
    Reuse of a rotated token revokes its entire session family.
    """

    token_hash = hash_refresh_token(raw_token)

    try:
        # Lock the session row to prevent concurrent rotations.
        statement = (
            select(UserSession)
            .where(UserSession.token_hash == token_hash)
            .with_for_update()
        )

        old_session = db.scalar(statement)

        if old_session is None:
            db.rollback()
            return None

        now = datetime.now(UTC)

        # A previously rotated token has been reused.
        if (
            old_session.revoked_at is not None
            and old_session.replaced_by_id is not None
        ):
            revoke_family = (
                update(UserSession)
                .where(
                    UserSession.family_id == old_session.family_id,
                    UserSession.revoked_at.is_(None),
                )
                .values(revoked_at=now)
            )

            db.execute(revoke_family)
            db.commit()
            return None

        # Reject expired or otherwise revoked sessions.
        if old_session.revoked_at is not None or old_session.expires_at <= now:
            db.rollback()
            return None

        # Reject sessions belonging to inactive or deleted users.
        user = db.get(User, old_session.user_id)

        if user is None or not user.is_active:
            db.rollback()
            return None

        # Generate the replacement refresh token.
        new_raw_token = generate_refresh_token()
        new_session_id = uuid.uuid4()

        new_session = UserSession(
            id=new_session_id,
            user_id=old_session.user_id,
            family_id=old_session.family_id,
            token_hash=hash_refresh_token(new_raw_token),
            expires_at=(now + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)),
        )

        # Stage the replacement session.
        db.add(new_session)

        # Insert it into the database within the current transaction.
        # This ensures the referenced ID exists before updating the old session.
        db.flush()

        # Now update the old session.
        old_session.revoked_at = now
        old_session.replaced_by_id = new_session_id
        old_session.last_used_at = now

        # Commit both changes atomically.
        db.commit()
        db.refresh(new_session)

        return new_session, new_raw_token

    except Exception:
        db.rollback()
        raise


def revoke_user_session(
    db: Session,
    user_id: uuid.UUID,
    raw_token: str,
) -> bool:
    """Revoke one active session belonging to a user."""

    token_hash = hash_refresh_token(raw_token)

    session = db.scalar(
        select(UserSession).where(
            UserSession.token_hash == token_hash,
            UserSession.user_id == user_id,
        )
    )

    if session is None or session.revoked_at is not None:
        return False

    session.revoked_at = datetime.now(UTC)
    db.commit()

    return True


def revoke_all_user_sessions(
    db: Session,
    user_id: uuid.UUID,
) -> int:
    now = datetime.now(UTC)

    result = db.execute(
        update(UserSession)
        .where(
            UserSession.user_id == user_id,
            UserSession.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )

    return result.rowcount or 0
