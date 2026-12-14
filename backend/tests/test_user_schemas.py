from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.modules.users.schemas import UserCreate, UserResponse


def test_valid_user_creation():
    user = UserCreate(
        email="ankush@example.com",
        display_name="Ankush",
        password="AurexSecurePass123!",
    )

    assert user.email == "ankush@example.com"
    assert user.display_name == "Ankush"


def test_invalid_email_rejected():
    with pytest.raises(ValidationError):
        UserCreate(
            email="invalid-email",
            display_name="Ankush",
            password="AurexSecurePass123!",
        )


def test_short_password_rejected():
    with pytest.raises(ValidationError):
        UserCreate(
            email="ankush@example.com",
            display_name="Ankush",
            password="Short123!",
        )


def test_user_response_excludes_password_hash():
    user_data = {
        "id": uuid4(),
        "email": "ankush@example.com",
        "display_name": "Ankush",
        "is_active": True,
        "created_at": datetime.now(UTC),
    }

    user = UserResponse(**user_data)

    assert user.email == "ankush@example.com"
    assert "password_hash" not in user.model_dump()
