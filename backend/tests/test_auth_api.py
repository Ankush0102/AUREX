from datetime import timedelta

import pytest

from app.core.security import create_access_token
from app.modules.users.service import create_user
from app.modules.users.session_service import (
    create_user_session,
    get_active_session,
)


def test_profile_without_token_returns_401(client):
    response = client.get("/api/v1/users/me")

    assert response.status_code == 401


def test_profile_with_valid_token_returns_user(
    client,
    db_session,
):
    user = create_user(
        db=db_session,
        email="auth@example.com",
        display_name="Auth User",
        password="AurexSecurePass123!",
    )

    token = create_access_token(
        subject=str(user.id),
        token_version=user.token_version,
    )

    response = client.get(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 200
    assert response.json()["email"] == "auth@example.com"
    assert response.json()["display_name"] == "Auth User"
    assert "password_hash" not in response.json()


def test_profile_with_invalid_token_returns_401(client):
    response = client.get(
        "/api/v1/users/me",
        headers={"Authorization": "Bearer invalid.token.value"},
    )

    assert response.status_code == 401


def test_profile_with_expired_token_returns_401(
    client,
    db_session,
):
    user = create_user(
        db=db_session,
        email="expired@example.com",
        display_name="Expired User",
        password="AurexSecurePass123!",
    )

    token = create_access_token(
        subject=str(user.id),
        token_version=user.token_version,
        expires_delta=timedelta(seconds=-1),
    )

    response = client.get(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


def test_login_returns_access_and_refresh_tokens(client, db_session):
    create_user(
        db=db_session,
        email="login@example.com",
        display_name="Login User",
        password="AurexSecurePass123!",
    )

    response = client.post(
        "/api/v1/users/login",
        json={
            "email": "login@example.com",
            "password": "AurexSecurePass123!",
        },
    )

    assert response.status_code == 200

    data = response.json()

    assert data["access_token"]
    assert data["refresh_token"]
    assert data["token_type"] == "bearer"
    assert data["expires_in"] == 900


def test_login_with_invalid_password_returns_401(client, db_session):
    create_user(
        db=db_session,
        email="wrongpass@example.com",
        display_name="Wrong Password",
        password="AurexSecurePass123!",
    )

    response = client.post(
        "/api/v1/users/login",
        json={
            "email": "wrongpass@example.com",
            "password": "IncorrectPassword123!",
        },
    )

    assert response.status_code == 401


def test_refresh_returns_new_token_pair(client, db_session):
    user = create_user(
        db=db_session,
        email="refresh@example.com",
        display_name="Refresh User",
        password="AurexSecurePass123!",
    )

    _, old_refresh_token = create_user_session(db_session, user.id)

    response = client.post(
        "/api/v1/users/refresh",
        json={"refresh_token": old_refresh_token},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["access_token"]
    assert data["refresh_token"]
    assert data["refresh_token"] != old_refresh_token
    assert data["token_type"] == "bearer"
    assert data["expires_in"] == 900

    assert get_active_session(db_session, old_refresh_token) is None
    assert get_active_session(db_session, data["refresh_token"]) is not None


def test_reused_refresh_token_returns_401(client, db_session):
    user = create_user(
        db=db_session,
        email="replay@example.com",
        display_name="Replay User",
        password="AurexSecurePass123!",
    )

    _, old_refresh_token = create_user_session(db_session, user.id)

    first_response = client.post(
        "/api/v1/users/refresh",
        json={"refresh_token": old_refresh_token},
    )

    assert first_response.status_code == 200

    new_refresh_token = first_response.json()["refresh_token"]

    second_response = client.post(
        "/api/v1/users/refresh",
        json={"refresh_token": old_refresh_token},
    )

    assert second_response.status_code == 401
    assert get_active_session(db_session, new_refresh_token) is None


def test_invalid_refresh_token_returns_401(client):
    response = client.post(
        "/api/v1/users/refresh",
        json={"refresh_token": "invalid-refresh-token"},
    )

    assert response.status_code == 401


def test_logout_revokes_current_session(client, db_session):
    user = create_user(
        db=db_session,
        email="logout-api@example.com",
        display_name="Logout API User",
        password="AurexSecurePass123!",
    )

    access_token = create_access_token(
        subject=str(user.id), token_version=user.token_version
    )
    _, refresh_token = create_user_session(db_session, user.id)

    response = client.post(
        "/api/v1/users/logout",
        json={"refresh_token": refresh_token},
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert response.status_code == 204
    assert get_active_session(db_session, refresh_token) is None


def test_logout_all_revokes_all_sessions(client, db_session):
    user = create_user(
        db=db_session,
        email="logout-all-api@example.com",
        display_name="Logout All API User",
        password="AurexSecurePass123!",
    )

    access_token = create_access_token(
        subject=str(user.id), token_version=user.token_version
    )

    _, token_one = create_user_session(db_session, user.id)
    _, token_two = create_user_session(db_session, user.id)

    response = client.post(
        "/api/v1/users/logout-all",
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert response.status_code == 204
    assert get_active_session(db_session, token_one) is None
    assert get_active_session(db_session, token_two) is None


def test_user_cannot_revoke_another_users_session(client, db_session):
    user_one = create_user(
        db=db_session,
        email="owner@example.com",
        display_name="Session Owner",
        password="AurexSecurePass123!",
    )

    user_two = create_user(
        db=db_session,
        email="attacker@example.com",
        display_name="Other User",
        password="AurexSecurePass123!",
    )

    access_token = create_access_token(
        subject=str(user_two.id), token_version=user_two.token_version
    )
    _, refresh_token = create_user_session(db_session, user_one.id)

    response = client.post(
        "/api/v1/users/logout",
        json={"refresh_token": refresh_token},
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert response.status_code == 204
    assert get_active_session(db_session, refresh_token) is not None


def test_logout_all_invalidates_existing_access_token(
    client,
    db_session,
):
    user = create_user(
        db=db_session,
        email="token-version@example.com",
        display_name="Token Version User",
        password="AurexSecurePass123!",
    )

    access_token = create_access_token(
        subject=str(user.id),
        token_version=user.token_version,
    )

    headers = {
        "Authorization": f"Bearer {access_token}",
    }

    logout_response = client.post(
        "/api/v1/users/logout-all",
        headers=headers,
    )

    assert logout_response.status_code == 204

    profile_response = client.get(
        "/api/v1/users/me",
        headers=headers,
    )

    assert profile_response.status_code == 401

def test_logout_all_rolls_back_if_transaction_fails(
    client,
    db_session,
    monkeypatch,
):
    user = create_user(
        db=db_session,
        email="rollback@example.com",
        display_name="Rollback User",
        password="AurexSecurePass123!",
    )

    access_token = create_access_token(
        subject=str(user.id),
        token_version=user.token_version,
    )

    _, refresh_token = create_user_session(
        db_session,
        user.id,
    )

    def fail_commit():
        raise RuntimeError("Simulated database commit failure")

    monkeypatch.setattr(db_session, "commit", fail_commit)

    headers = {
        "Authorization": f"Bearer {access_token}",
    }

    with pytest.raises(RuntimeError):
        client.post(
            "/api/v1/users/logout-all",
            headers=headers,
        )

    # Roll back the failed transaction.
    db_session.rollback()

    monkeypatch.undo()

    # Reload the user from the database.
    db_session.refresh(user)

    # Neither operation should have been persisted.
    assert user.token_version == 0
    assert get_active_session(db_session, refresh_token) is not None