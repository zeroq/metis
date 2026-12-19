import os

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

User = get_user_model()

pytestmark = pytest.mark.django_db


@pytest.fixture
def users():
    return {
        "lead": User.objects.create_user(
            username="lead",
            password="correct-horse-battery",
            first_name="Engagement",
            last_name="Lead",
            email="lead@example.test",
        ),
        "inactive": User.objects.create_user(
            username="inactive",
            password="correct-horse-battery",
            is_active=False,
        ),
    }


def _csrf_login_client():
    client = APIClient(enforce_csrf_checks=True)
    response = client.get("/api/auth/session/")
    assert response.status_code == 200
    token = client.cookies["csrftoken"].value
    return client, token


def test_session_endpoint_returns_anonymous_session_and_sets_csrf_cookie():
    client = APIClient()
    response = client.get("/api/auth/session/")

    assert response.status_code == 200
    assert response.data == {"authenticated": False, "user": None}
    assert response.cookies["csrftoken"].value
    assert settings.CSRF_COOKIE_HTTPONLY is False
    assert settings.CSRF_COOKIE_SAMESITE == "Lax"
    assert settings.SESSION_COOKIE_HTTPONLY is True
    assert settings.SESSION_COOKIE_SAMESITE == "Lax"


def test_login_and_logout_flow_with_csrf_and_session_rotation(users):
    client, csrf_token = _csrf_login_client()
    credentials = {"username": "lead", "password": "correct-horse-battery"}

    denied = client.post("/api/auth/login/", credentials, format="json")
    assert denied.status_code == 403
    assert "CSRF Failed" in denied.data["detail"]

    bad_password = client.post(
        "/api/auth/login/",
        {"username": "lead", "password": "wrong"},
        format="json",
        HTTP_X_CSRFTOKEN=csrf_token,
    )
    assert bad_password.status_code == 401
    assert bad_password.data == {"detail": "Invalid username or password."}

    logged_in = client.post(
        "/api/auth/login/",
        credentials,
        format="json",
        HTTP_X_CSRFTOKEN=csrf_token,
    )
    assert logged_in.status_code == 200, logged_in.data
    assert logged_in.data["authenticated"] is True
    assert logged_in.data["user"] == {
        "id": users["lead"].id,
        "username": "lead",
        "email": "lead@example.test",
        "first_name": "Engagement",
        "last_name": "Lead",
        "is_staff": False,
        "is_superuser": False,
    }
    assert "password" not in logged_in.data["user"]
    assert settings.SESSION_COOKIE_NAME in logged_in.cookies
    rotated_token = client.cookies["csrftoken"].value
    assert rotated_token and rotated_token != csrf_token

    session = client.get("/api/auth/session/")
    assert session.status_code == 200
    assert session.data["authenticated"] is True
    assert session.data["user"]["username"] == "lead"

    logout_without_csrf = client.post("/api/auth/logout/")
    assert logout_without_csrf.status_code == 403

    logged_out = client.post(
        "/api/auth/logout/",
        HTTP_X_CSRFTOKEN=rotated_token,
    )
    assert logged_out.status_code == 204
    assert client.get("/api/auth/session/").data == {
        "authenticated": False,
        "user": None,
    }


def test_login_rejects_invalid_input_and_inactive_users(users):
    client, csrf_token = _csrf_login_client()

    missing = client.post(
        "/api/auth/login/",
        {"username": "lead"},
        format="json",
        HTTP_X_CSRFTOKEN=csrf_token,
    )
    assert missing.status_code == 400
    assert "password" in missing.data

    blank = client.post(
        "/api/auth/login/",
        {"username": "   ", "password": "x"},
        format="json",
        HTTP_X_CSRFTOKEN=csrf_token,
    )
    assert blank.status_code == 400
    assert "username" in blank.data

    inactive = client.post(
        "/api/auth/login/",
        {"username": "inactive", "password": "correct-horse-battery"},
        format="json",
        HTTP_X_CSRFTOKEN=csrf_token,
    )
    assert inactive.status_code == 401
    assert inactive.data == {"detail": "Invalid username or password."}


def test_public_health_and_session_endpoints_do_not_leak_protected_data(users):
    client = APIClient()

    assert client.get("/api/health/").status_code == 200
    assert client.get("/api/auth/session/").status_code == 200

    protected_requests = (
        ("get", "/api/engagements/", None),
        ("get", "/api/engagements/unknown/", None),
        ("post", "/api/engagements/unknown/scope-rules/", {}),
        ("post", "/api/auth/logout/", None),
    )
    for method, url, payload in protected_requests:
        response = getattr(client, method)(
            url, payload, format="json"
        ) if payload is not None else getattr(client, method)(url)
        assert response.status_code in (401, 403), (method, url, response.status_code)


def test_secure_cookie_settings_are_driven_by_environment():
    # Base settings default to non-secure cookies for local HTTP development,
    # while deployment can enable secure cookies via DJANGO_SECURE_COOKIES.
    assert settings.SESSION_COOKIE_SECURE == settings.CSRF_COOKIE_SECURE
    assert settings.CSRF_TRUSTED_ORIGINS == [
        origin.strip()
        for origin in os.environ.get("CSRF_TRUSTED_ORIGINS", "").split(",")
        if origin.strip()
    ]
