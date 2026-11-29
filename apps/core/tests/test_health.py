from http import HTTPStatus

import pytest
from django.test import Client


@pytest.mark.django_db
def test_health_returns_ok() -> None:
    response = Client().get("/health/")
    assert response.status_code == HTTPStatus.OK
    assert response.json() == {"status": "ok"}
