import pytest

from app.core.security import verify_password
from app.modules.users.service import (
    authenticate_user,
    create_user,
    get_user_by_email,
    get_user_by_id,
)


def test_create_user(db_session):
    user = create_user(
        db=db_session,
        email="ankush@example.com",
        display_name="Ankush",
        password="AurexTestPassword123!",
    )

    assert user.id is not None
    assert user.email == "ankush@example.com"
    assert user.display_name == "Ankush"
    assert user.is_active is True

    # Password must never be stored as plaintext.
    assert user.password_hash != "AurexTestPassword123!"
    assert verify_password(
        "AurexTestPassword123!",
        user.password_hash,
    )


def test_get_user_by_id(db_session):
    created_user = create_user(
        db=db_session,
        email="test@example.com",
        display_name="Test User",
        password="AurexTestPassword123!",
    )

    found_user = get_user_by_id(db_session, created_user.id)

    assert found_user is not None
    assert found_user.id == created_user.id


def test_get_user_by_email(db_session):
    create_user(
        db=db_session,
        email="test@example.com",
        display_name="Test User",
        password="AurexTestPassword123!",
    )

    found_user = get_user_by_email(
        db_session,
        "TEST@EXAMPLE.COM",
    )

    assert found_user is not None
    assert found_user.email == "test@example.com"


def test_get_nonexistent_user(db_session):
    found_user = get_user_by_email(
        db_session,
        "missing@example.com",
    )

    assert found_user is None


def test_create_user_with_duplicate_email(db_session):
    create_user(
        db=db_session,
        email="duplicate@example.com",
        display_name="First User",
        password="AurexTestPassword123!",
    )

    with pytest.raises(
        ValueError,
        match="A user with this email already exists.",
    ):
        create_user(
            db=db_session,
            email="DUPLICATE@example.com",
            display_name="Second User",
            password="AnotherPassword123!",
        )

    # The original user must still exist.
    user = get_user_by_email(
        db_session,
        "duplicate@example.com",
    )

    assert user is not None
    assert user.display_name == "First User"


def test_authenticate_user_success(db_session):
    create_user(
        db=db_session,
        email="login@example.com",
        display_name="Login User",
        password="AurexSecurePass123!",
    )

    user = authenticate_user(
        db_session,
        "LOGIN@example.com",
        "AurexSecurePass123!",
    )

    assert user is not None
    assert user.email == "login@example.com"


def test_authenticate_user_wrong_password(db_session):
    create_user(
        db=db_session,
        email="login@example.com",
        display_name="Login User",
        password="AurexSecurePass123!",
    )

    user = authenticate_user(
        db_session,
        "login@example.com",
        "WrongPassword123!",
    )

    assert user is None


def test_authenticate_inactive_user(db_session):
    user = create_user(
        db=db_session,
        email="inactive@example.com",
        display_name="Inactive User",
        password="AurexSecurePass123!",
    )

    user.is_active = False
    db_session.commit()

    result = authenticate_user(
        db_session,
        "inactive@example.com",
        "AurexSecurePass123!",
    )

    assert result is None
