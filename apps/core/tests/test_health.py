from http import HTTPStatus

import pytest
from django.db import connection
from django.db.utils import DatabaseError
from django.test import Client
from pytest_django.fixtures import Settings

CONTAINER_HOST = "127.0.0.1:8000"
PUBLIC_HOST = "api.example.com"


@pytest.mark.django_db
def test_health_returns_ok() -> None:
    response = Client().get("/health/")
    assert response.status_code == HTTPStatus.OK
    assert response.json() == {"status": "ok"}


@pytest.mark.django_db
def test_health_reports_an_unreachable_database(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_to_connect() -> None:
        raise DatabaseError

    monkeypatch.setattr(connection, "ensure_connection", fail_to_connect)

    response = Client().get("/health/")

    assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    assert response.json() == {"status": "error", "database": "unreachable"}


@pytest.mark.django_db
def test_health_answers_the_container_check_despite_https_redirect_and_allowed_hosts(
    settings: Settings,
) -> None:
    settings.SECURE_SSL_REDIRECT = True
    settings.ALLOWED_HOSTS = [PUBLIC_HOST]

    response = Client().get("/health/", headers={"host": CONTAINER_HOST})

    assert response.status_code == HTTPStatus.OK
    assert response.json() == {"status": "ok"}


@pytest.mark.parametrize(
    ("host", "expected_status"),
    [
        (CONTAINER_HOST, HTTPStatus.BAD_REQUEST),
        (PUBLIC_HOST, HTTPStatus.MOVED_PERMANENTLY),
    ],
)
def test_other_pages_still_check_the_host_and_redirect_to_https(
    settings: Settings, host: str, expected_status: HTTPStatus
) -> None:
    settings.SECURE_SSL_REDIRECT = True
    settings.ALLOWED_HOSTS = [PUBLIC_HOST]

    response = Client().get("/api/v1/me/", headers={"host": host})

    assert response.status_code == expected_status
