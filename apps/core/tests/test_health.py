from http import HTTPStatus

import pytest
from django.db import connection
from django.db.utils import DatabaseError
from django.test import Client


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
