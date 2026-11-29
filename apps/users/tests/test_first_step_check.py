from http import HTTPStatus

import pytest
from django.core import mail
from rest_framework.throttling import ScopedRateThrottle

from apps.users.models import User

from .factories import UserFactory
from .sign_up import check_first_step, first_step_form

pytestmark = pytest.mark.django_db


def test_valid_details_pass_without_creating_a_user() -> None:
    response = check_first_step(first_step_form())

    assert response.status_code == HTTPStatus.NO_CONTENT
    assert not User.objects.exists()
    assert mail.outbox == []


def test_taken_email_is_reported_in_german() -> None:
    UserFactory.create(email="ada@example.com")

    response = check_first_step(first_step_form(email="ADA@example.com"))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json()["email"] == ["Diese E-Mail-Adresse wird bereits verwendet."]


def test_weak_password_is_reported() -> None:
    response = check_first_step(first_step_form(password="12345678"))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "password" in response.json()


def test_password_similar_to_the_name_is_reported_in_german() -> None:
    response = check_first_step(
        first_step_form(full_name="Lovelace Augusta", password="lovelaceaugusta")
    )

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "Das Passwort ist deinem Namen zu ähnlich." in response.json()["password"]


def test_password_similar_to_the_email_is_reported_in_german() -> None:
    response = check_first_step(first_step_form(email="ada@example.com", password="adaexample"))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "Das Passwort ist deiner E-Mail-Adresse zu ähnlich." in response.json()["password"]


@pytest.mark.parametrize("accepted", [None, False], ids=["missing", "false"])
def test_privacy_policy_must_be_accepted(*, accepted: bool | None) -> None:
    response = check_first_step(first_step_form(accept_privacy_policy=accepted))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "accept_privacy_policy" in response.json()


@pytest.mark.parametrize("missing", ["full_name", "email", "password"])
def test_every_text_field_is_required(missing: str) -> None:
    response = check_first_step(first_step_form(**{missing: None}))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert missing in response.json()


def test_all_field_errors_are_reported_at_once() -> None:
    UserFactory.create(email="ada@example.com")

    response = check_first_step(first_step_form(password="12345678", accept_privacy_policy=False))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert {"email", "password", "accept_privacy_policy"} <= response.json().keys()


def test_password_is_checked_even_when_the_name_is_missing() -> None:
    response = check_first_step(first_step_form(full_name=None, password="12345678"))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert {"full_name", "password"} <= response.json().keys()


def test_password_similarity_is_checked_against_what_was_typed() -> None:
    response = check_first_step(
        first_step_form(
            email="not-an-email", full_name="Lovelace Augusta", password="lovelaceaugusta"
        )
    )

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert {"email", "password"} <= response.json().keys()


def test_first_step_check_is_rate_limited(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ScopedRateThrottle, "THROTTLE_RATES", {"sign_up_check": "2/hour"})

    statuses = [check_first_step(first_step_form()).status_code for _ in range(3)]

    assert statuses == [HTTPStatus.NO_CONTENT, HTTPStatus.NO_CONTENT, HTTPStatus.TOO_MANY_REQUESTS]
