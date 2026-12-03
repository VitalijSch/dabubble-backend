from datetime import timedelta
from http import HTTPStatus

import pytest
from django.core import mail
from django.utils import timezone
from pytest_django.fixtures import Settings
from rest_framework.test import APIClient
from rest_framework.throttling import ScopedRateThrottle

from apps.users.models import User

from .email_change import (
    ADA_NEW_EMAIL,
    CONFIRM_SUBJECT,
    EMAIL_CHANGED_SUBJECT,
    SAME_EMAIL,
    WRONG_PASSWORD,
    EmailChangeRequests,
    email_change_link_query,
    move_clock_of_email_change_links_to,
)
from .factories import GoogleUserFactory, GuestFactory, UserFactory
from .log_in import ADA_EMAIL, browser_with_csrf_cookie, current_user, log_in, login_form
from .password_reset import subjects_sent_to
from .profile import PROFILE_NOT_EDITABLE, logged_in_as, saved_version_of
from .sign_up import LINK_UNUSABLE

pytestmark = pytest.mark.django_db

EMAIL_TAKEN = "Diese E-Mail-Adresse wird bereits verwendet."


def ada() -> User:
    return UserFactory.create(email=ADA_EMAIL, full_name="Ada Lovelace")


def can_log_in_as(email: str) -> bool:
    answer = log_in(browser_with_csrf_cookie(), login_form(email=email))
    return answer.status_code == HTTPStatus.OK


def test_asking_to_change_the_email_sends_a_link_to_the_new_address(
    email_change: EmailChangeRequests,
) -> None:
    response = email_change.ask_for_link(logged_in_as(ada()))

    assert response.status_code == HTTPStatus.ACCEPTED, response.json()
    assert subjects_sent_to(ADA_NEW_EMAIL) == [CONFIRM_SUBJECT]
    assert subjects_sent_to(ADA_EMAIL) == []


def test_email_stays_the_same_until_the_link_is_used(email_change: EmailChangeRequests) -> None:
    user = ada()

    email_change.ask_for_link(logged_in_as(user))

    assert saved_version_of(user).email == ADA_EMAIL
    assert can_log_in_as(ADA_EMAIL)


def test_new_email_waits_for_confirmation_in_the_profile(
    email_change: EmailChangeRequests,
) -> None:
    browser = logged_in_as(ada())

    email_change.ask_for_link(browser)

    assert current_user(browser).json()["pending_email"] == ADA_NEW_EMAIL


def test_profile_without_a_waiting_email_has_a_blank_pending_email() -> None:
    assert current_user(logged_in_as(ada())).json()["pending_email"] == ""


def test_new_email_is_stored_in_lower_case(email_change: EmailChangeRequests) -> None:
    user = ada()

    email_change.ask_for_link(logged_in_as(user), email="  Ada.Lovelace@Example.COM ")

    assert saved_version_of(user).pending_email == ADA_NEW_EMAIL


def test_link_changes_the_email(email_change: EmailChangeRequests) -> None:
    user = ada()
    email_change.ask_for_link(logged_in_as(user))

    response = email_change.confirm(email_change_link_query())

    assert response.status_code == HTTPStatus.NO_CONTENT, response.json()
    saved_ada = saved_version_of(user)
    assert saved_ada.email == ADA_NEW_EMAIL
    assert saved_ada.pending_email == ""


def test_after_the_change_only_the_new_email_logs_in(email_change: EmailChangeRequests) -> None:
    email_change.ask_for_link(logged_in_as(ada()))

    email_change.confirm(email_change_link_query())

    assert can_log_in_as(ADA_NEW_EMAIL)
    assert not can_log_in_as(ADA_EMAIL)


def test_old_address_is_told_that_the_email_changed(email_change: EmailChangeRequests) -> None:
    email_change.ask_for_link(logged_in_as(ada()))

    email_change.confirm(email_change_link_query())

    assert subjects_sent_to(ADA_EMAIL) == [EMAIL_CHANGED_SUBJECT]


def test_session_stays_logged_in_after_the_change(email_change: EmailChangeRequests) -> None:
    ada()
    browser = browser_with_csrf_cookie()
    log_in(browser, login_form())
    email_change.ask_for_link(logged_in_as(User.objects.get(email=ADA_EMAIL)))

    email_change.confirm(email_change_link_query())

    assert current_user(browser).json()["email"] == ADA_NEW_EMAIL


def test_link_works_only_once(email_change: EmailChangeRequests) -> None:
    email_change.ask_for_link(logged_in_as(ada()))
    link_query = email_change_link_query()
    email_change.confirm(link_query)

    response = email_change.confirm(link_query)

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json() == {"detail": LINK_UNUSABLE}


def test_newer_request_makes_the_older_link_unusable(email_change: EmailChangeRequests) -> None:
    browser = logged_in_as(ada())
    email_change.ask_for_link(browser)
    older_link_query = email_change_link_query()
    email_change.ask_for_link(browser, email="countess@example.com")

    response = email_change.confirm(older_link_query)

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert saved_version_of(User.objects.get(email=ADA_EMAIL)).pending_email == (
        "countess@example.com"
    )


def test_link_works_until_the_end_of_its_lifetime(
    email_change: EmailChangeRequests, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    email_change.ask_for_link(logged_in_as(ada()))
    last_valid_moment = timezone.now() + settings.EMAIL_CHANGE_LINK_LIFETIME
    move_clock_of_email_change_links_to(last_valid_moment.replace(tzinfo=None), monkeypatch)

    response = email_change.confirm(email_change_link_query())

    assert response.status_code == HTTPStatus.NO_CONTENT


def test_link_is_unusable_after_its_lifetime(
    email_change: EmailChangeRequests, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    email_change.ask_for_link(logged_in_as(ada()))
    first_expired_moment = (
        timezone.now() + settings.EMAIL_CHANGE_LINK_LIFETIME + timedelta(seconds=2)
    )
    move_clock_of_email_change_links_to(first_expired_moment.replace(tzinfo=None), monkeypatch)

    response = email_change.confirm(email_change_link_query())

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json() == {"detail": LINK_UNUSABLE}


@pytest.mark.parametrize(
    "broken_query",
    [
        {"uid": "not-base64", "token": "abc-def"},
        {"uid": "OTk5OTk5", "token": "abc-def"},
    ],
)
def test_broken_link_is_unusable(
    email_change: EmailChangeRequests, broken_query: dict[str, str]
) -> None:
    email_change.ask_for_link(logged_in_as(ada()))

    response = email_change.confirm(broken_query)

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json() == {"detail": LINK_UNUSABLE}


def test_link_without_uid_and_token_gets_field_errors(email_change: EmailChangeRequests) -> None:
    response = email_change.confirm({})

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert set(response.json()) == {"uid", "token"}


def test_email_taken_before_the_link_is_used_is_refused(
    email_change: EmailChangeRequests,
) -> None:
    user = ada()
    email_change.ask_for_link(logged_in_as(user))
    UserFactory.create(email=ADA_NEW_EMAIL)

    response = email_change.confirm(email_change_link_query())

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json() == {"detail": EMAIL_TAKEN}
    assert saved_version_of(user).email == ADA_EMAIL


def test_email_taken_in_the_moment_the_link_is_used_is_refused(
    email_change: EmailChangeRequests, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = ada()
    email_change.ask_for_link(logged_in_as(user))
    UserFactory.create(email=ADA_NEW_EMAIL)
    monkeypatch.setattr(User.objects, "is_email_taken", lambda _email: False)

    response = email_change.confirm(email_change_link_query())

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json() == {"detail": EMAIL_TAKEN}
    assert saved_version_of(user).email == ADA_EMAIL


def test_wrong_password_is_refused(email_change: EmailChangeRequests) -> None:
    response = email_change.ask_for_link(logged_in_as(ada()), password="not-my-password")

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json() == {"password": [WRONG_PASSWORD]}
    assert mail.outbox == []


def test_password_is_required(email_change: EmailChangeRequests) -> None:
    response = email_change.ask_for_link(logged_in_as(ada()), password="")

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "password" in response.json()


def test_email_of_another_account_is_refused(email_change: EmailChangeRequests) -> None:
    UserFactory.create(email=ADA_NEW_EMAIL)

    response = email_change.ask_for_link(logged_in_as(ada()))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json() == {"email": [EMAIL_TAKEN]}
    assert mail.outbox == []


@pytest.mark.parametrize("current_email", [ADA_EMAIL, ADA_EMAIL.upper()])
def test_current_email_is_refused(email_change: EmailChangeRequests, current_email: str) -> None:
    response = email_change.ask_for_link(logged_in_as(ada()), email=current_email)

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json() == {"email": [SAME_EMAIL]}


def test_invalid_email_is_refused(email_change: EmailChangeRequests) -> None:
    response = email_change.ask_for_link(logged_in_as(ada()), email="not-an-email")

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "email" in response.json()


def test_guest_cannot_change_the_email(email_change: EmailChangeRequests) -> None:
    response = email_change.ask_for_link(logged_in_as(GuestFactory.create()))

    assert response.status_code == HTTPStatus.FORBIDDEN
    assert response.json() == {"detail": PROFILE_NOT_EDITABLE}


def test_google_account_cannot_change_the_email(email_change: EmailChangeRequests) -> None:
    response = email_change.ask_for_link(logged_in_as(GoogleUserFactory.create()))

    assert response.status_code == HTTPStatus.FORBIDDEN
    assert response.json() == {"detail": PROFILE_NOT_EDITABLE}


def test_changing_the_email_needs_a_login(email_change: EmailChangeRequests) -> None:
    response = email_change.ask_for_link(APIClient())

    assert response.status_code == HTTPStatus.FORBIDDEN


def test_asking_to_change_the_email_is_rate_limited(
    email_change: EmailChangeRequests, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ScopedRateThrottle, "THROTTLE_RATES", {"email_change": "1/hour"})
    browser = logged_in_as(ada())

    statuses = [
        email_change.ask_for_link(browser, password="wrong-guess").status_code for _ in range(2)
    ]

    assert statuses == [HTTPStatus.BAD_REQUEST, HTTPStatus.TOO_MANY_REQUESTS]


def test_using_the_link_is_rate_limited(
    email_change: EmailChangeRequests, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ScopedRateThrottle, "THROTTLE_RATES", {"email_change_confirm": "1/hour"})

    statuses = [email_change.confirm({}).status_code for _ in range(2)]

    assert statuses == [HTTPStatus.BAD_REQUEST, HTTPStatus.TOO_MANY_REQUESTS]
