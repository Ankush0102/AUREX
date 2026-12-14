from datetime import UTC, datetime, timedelta

import jwt
import pytest

from app.core.config import settings
from app.core.security import (
    create_access_token,
    decode_access_token,
    generate_refresh_token,
    hash_password,
    hash_refresh_token,
    verify_password,
)


def test_password_hashing():
    password = "AurexTestPassword123!"

    hashed = hash_password(password)

    assert hashed != password
    assert hashed.startswith("$argon2id$")
    assert verify_password(password, hashed)


def test_wrong_password_fails():
    password = "AurexTestPassword123!"
    hashed = hash_password(password)

    assert not verify_password("WrongPassword123!", hashed)


def test_create_and_decode_access_token():
    user_id = "1e30a8c8-af82-4ac2-bb44-1508f96f1fd6"

    token = create_access_token(subject=user_id, token_version=0)
    payload = decode_access_token(token)

    assert payload["sub"] == user_id
    assert "iat" in payload
    assert "exp" in payload


def test_expired_access_token_rejected():
    token = create_access_token(
        subject="test-user",
        token_version=0,
        expires_delta=timedelta(seconds=-1),
    )

    with pytest.raises(jwt.ExpiredSignatureError):
        decode_access_token(token)


def test_tampered_access_token_rejected():
    token = create_access_token(subject="test-user", token_version=0)

    header, payload, signature = token.split(".")

    replacement = "A" if signature[-1] != "A" else "B"
    tampered_token = ".".join([header, payload, signature[:-1] + replacement])

    with pytest.raises(jwt.InvalidTokenError):
        decode_access_token(tampered_token)


def test_refresh_token_generation():
    token = generate_refresh_token()

    assert isinstance(token, str)
    assert len(token) >= 64


def test_refresh_tokens_are_unique():
    token_one = generate_refresh_token()
    token_two = generate_refresh_token()

    assert token_one != token_two


def test_refresh_token_hashing():
    token = generate_refresh_token()

    hashed = hash_refresh_token(token)

    assert len(hashed) == 64
    assert hashed != token
    assert hash_refresh_token(token) == hashed


def test_access_token_contains_access_type():
    token = create_access_token(subject="test-user", token_version=0)

    payload = decode_access_token(token)

    assert payload["type"] == "access"


def test_token_without_type_is_rejected():
    token = jwt.encode(
        {
            "sub": "test-user",
            "iat": datetime.now(UTC),
            "exp": datetime.now(UTC) + timedelta(minutes=5),
        },
        settings.jwt_secret_key.get_secret_value(),
        algorithm=settings.jwt_algorithm,
    )

    with pytest.raises(jwt.InvalidTokenError):
        decode_access_token(token)
