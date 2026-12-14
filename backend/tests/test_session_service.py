import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Event

from sqlalchemy import select, text

from app.core.security import hash_refresh_token
from app.models.session import UserSession
from app.modules.users.service import create_user
from app.modules.users.session_service import (
    create_user_session,
    get_active_session,
    revoke_all_user_sessions,
    revoke_user_session,
    rotate_refresh_token,
)


def create_test_user(db_session):
    return create_user(
        db=db_session,
        email="session@example.com",
        display_name="Session User",
        password="AurexSecurePass123!",
    )


def test_create_user_session(db_session):
    user = create_test_user(db_session)

    session, raw_token = create_user_session(
        db_session,
        user.id,
    )

    assert session.id is not None
    assert session.family_id == session.id
    assert session.user_id == user.id
    assert session.token_hash == hash_refresh_token(raw_token)
    assert session.token_hash != raw_token
    assert session.revoked_at is None
    assert session.expires_at > datetime.now(UTC)


def test_get_active_session(db_session):
    user = create_test_user(db_session)

    _, raw_token = create_user_session(
        db_session,
        user.id,
    )

    session = get_active_session(db_session, raw_token)

    assert session is not None
    assert session.user_id == user.id


def test_expired_session_rejected(db_session):
    user = create_test_user(db_session)

    session, raw_token = create_user_session(
        db_session,
        user.id,
    )

    session.expires_at = datetime.now(UTC) - timedelta(days=1)
    db_session.commit()

    result = get_active_session(db_session, raw_token)

    assert result is None


def test_revoked_session_rejected(db_session):
    user = create_test_user(db_session)

    session, raw_token = create_user_session(
        db_session,
        user.id,
    )

    session.revoked_at = datetime.now(UTC)
    db_session.commit()

    result = get_active_session(db_session, raw_token)

    assert result is None


def test_rotate_refresh_token(db_session):
    user = create_test_user(db_session)

    old_session, old_raw_token = create_user_session(
        db_session,
        user.id,
    )

    result = rotate_refresh_token(db_session, old_raw_token)

    assert result is not None

    new_session, new_raw_token = result

    assert new_session.id != old_session.id
    assert new_session.user_id == user.id
    assert new_session.family_id == old_session.family_id
    assert new_session.token_hash == hash_refresh_token(new_raw_token)
    assert new_session.token_hash != new_raw_token

    assert old_session.revoked_at is not None
    assert old_session.replaced_by_id == new_session.id
    assert old_session.last_used_at is not None

    assert get_active_session(db_session, old_raw_token) is None
    assert get_active_session(db_session, new_raw_token) is not None


def test_reused_refresh_token_revokes_family(db_session):
    user = create_test_user(db_session)

    old_session, old_raw_token = create_user_session(
        db_session,
        user.id,
    )

    first_rotation = rotate_refresh_token(
        db_session,
        old_raw_token,
    )

    assert first_rotation is not None

    new_session, new_raw_token = first_rotation

    # Reusing the original token should revoke the family.
    result = rotate_refresh_token(db_session, old_raw_token)

    assert result is None

    db_session.refresh(old_session)
    db_session.refresh(new_session)

    assert old_session.revoked_at is not None
    assert new_session.revoked_at is not None

    assert get_active_session(db_session, new_raw_token) is None


def test_invalid_refresh_token_rejected(db_session):
    result = rotate_refresh_token(
        db_session,
        "invalid-refresh-token",
    )

    assert result is None


def test_rotate_expired_refresh_token_rejected(db_session):
    user = create_test_user(db_session)

    session, raw_token = create_user_session(
        db_session,
        user.id,
    )

    session.expires_at = datetime.now(UTC) - timedelta(days=1)
    db_session.commit()

    result = rotate_refresh_token(db_session, raw_token)

    assert result is None


def test_concurrent_refresh_token_rotation(
    independent_db_sessions,
):
    setup_db = independent_db_sessions()

    user = create_test_user(setup_db)

    old_session, raw_token = create_user_session(
        setup_db,
        user.id,
    )

    old_session_id = old_session.id
    setup_db.close()

    first_lock_acquired = Event()
    release_first_request = Event()
    second_pid_ready = Event()

    second_backend_pid = None

    def first_request():
        db = independent_db_sessions()

        try:
            db.scalar(
                select(UserSession)
                .where(UserSession.id == old_session_id)
                .with_for_update()
            )

            first_lock_acquired.set()

            if not release_first_request.wait(timeout=15):
                raise TimeoutError("First request was not released.")

            return rotate_refresh_token(db, raw_token)

        finally:
            db.close()

    def second_request():
        nonlocal second_backend_pid

        if not first_lock_acquired.wait(timeout=10):
            raise TimeoutError("First request did not acquire the lock.")

        db = independent_db_sessions()

        try:
            second_backend_pid = db.scalar(select(text("pg_backend_pid()")))

            second_pid_ready.set()

            return rotate_refresh_token(db, raw_token)

        finally:
            db.close()

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            first_future = executor.submit(first_request)

            assert first_lock_acquired.wait(timeout=10)

            second_future = executor.submit(second_request)

            assert second_pid_ready.wait(timeout=10)

            observer_db = independent_db_sessions()

            try:
                deadline = time.monotonic() + 10
                lock_wait_detected = False

                while time.monotonic() < deadline:
                    wait_event_type = observer_db.execute(
                        text("""
                            SELECT wait_event_type
                            FROM pg_stat_activity
                            WHERE pid = :pid
                        """),
                        {"pid": second_backend_pid},
                    ).scalar_one_or_none()

                    if wait_event_type == "Lock":
                        lock_wait_detected = True
                        break

                    time.sleep(0.05)

                assert lock_wait_detected, (
                    "Second request never entered a PostgreSQL lock wait."
                )

            finally:
                observer_db.close()

            release_first_request.set()

            first_result = first_future.result(timeout=10)
            second_result = second_future.result(timeout=10)

    finally:
        release_first_request.set()

    successful_rotations = sum(
        result is not None for result in (first_result, second_result)
    )

    assert successful_rotations == 1

    successful_result = first_result if first_result is not None else second_result

    assert successful_result is not None

    _, new_raw_token = successful_result

    verification_db = independent_db_sessions()

    try:
        assert (
            get_active_session(
                verification_db,
                new_raw_token,
            )
            is None
        )

    finally:
        verification_db.close()


def test_reusing_older_token_revokes_entire_token_chain(db_session):
    user = create_user(
        db_session,
        email="token-chain@example.com",
        display_name="Token Chain",
        password="a-secure-test-password",
    )

    original_session, token_a = create_user_session(db_session, user.id)

    session_b, token_b = rotate_refresh_token(db_session, token_a)

    session_c, token_c = rotate_refresh_token(db_session, token_b)

    assert session_b.family_id == original_session.family_id
    assert session_c.family_id == original_session.family_id

    # C should be active before the old token is reused.
    assert get_active_session(db_session, token_c) is not None

    # Reusing A must revoke the entire family.
    result = rotate_refresh_token(db_session, token_a)
    assert result is None

    # The latest token must no longer work.
    assert get_active_session(db_session, token_c) is None

    family_sessions = db_session.scalars(
        select(UserSession).where(UserSession.family_id == original_session.family_id)
    ).all()

    assert len(family_sessions) == 3
    assert all(session.revoked_at is not None for session in family_sessions)


def test_inactive_user_cannot_rotate_refresh_token(db_session):
    user = create_user(
        db_session,
        email="inactive@example.com",
        display_name="Inactive User",
        password="a-secure-test-password",
    )

    _, raw_token = create_user_session(db_session, user.id)

    user.is_active = False
    db_session.commit()

    result = rotate_refresh_token(db_session, raw_token)

    assert result is None


def test_deleted_user_cannot_rotate_refresh_token(db_session):
    user = create_user(
        db_session,
        email="deleted@example.com",
        display_name="Deleted User",
        password="a-secure-test-password",
    )

    _, raw_token = create_user_session(db_session, user.id)

    db_session.delete(user)
    db_session.commit()

    result = rotate_refresh_token(db_session, raw_token)

    assert result is None


def test_revoke_user_session(db_session):
    user = create_user(
        db_session,
        email="logout@example.com",
        display_name="Logout User",
        password="a-secure-test-password",
    )

    _, token = create_user_session(db_session, user.id)

    assert revoke_user_session(db_session, user.id, token)
    assert get_active_session(db_session, token) is None


def test_revoke_all_user_sessions(db_session):
    user = create_user(
        db_session,
        email="logoutall@example.com",
        display_name="Logout All User",
        password="a-secure-test-password",
    )

    _, token_one = create_user_session(db_session, user.id)
    _, token_two = create_user_session(db_session, user.id)

    revoked_count = revoke_all_user_sessions(db_session, user.id)

    assert revoked_count == 2
    assert get_active_session(db_session, token_one) is None
    assert get_active_session(db_session, token_two) is None
