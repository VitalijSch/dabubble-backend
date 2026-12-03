from http import HTTPStatus

import pytest
from django.core import mail
from pytest_django.fixtures import Settings
from rest_framework.throttling import ScopedRateThrottle

from apps.users.throttling import PasswordResetEmailRateThrottle

from .factories import GoogleUserFactory, GuestFactory, UserFactory
from .log_in import (
    ADA_EMAIL,
    CSRF_CHECK_FAILED,
    browser_with_csrf_cookie,
    browser_without_csrf_cookie,
)
from .password_reset import (
    GOOGLE_HINT_SUBJECT,
    RESET_SUBJECT,
    VERIFY_SUBJECT,
    PasswordResetRequests,
    reset_link,
    subjects_sent_to,
)

pytestmark = pytest.mark.django_db


def test_active_account_gets_a_reset_link(password_reset: PasswordResetRequests) -> None:
    UserFactory.create(email=ADA_EMAIL)

    response = password_reset.ask_for_link(browser_with_csrf_cookie(), ADA_EMAIL)

    assert response.status_code == HTTPStatus.ACCEPTED
    assert subjects_sent_to(ADA_EMAIL) == [RESET_SUBJECT]


def test_reset_link_points_to_the_frontend_reset_page(
    password_reset: PasswordResetRequests, settings: Settings
) -> None:
    settings.FRONTEND_URL = "https://app.dabubble.example"
    UserFactory.create(email=ADA_EMAIL)

    password_reset.ask_for_link(browser_with_csrf_cookie(), ADA_EMAIL)

    assert reset_link().startswith("https://app.dabubble.example/reset-password?uid=")


def test_reset_link_ignores_a_forged_host_header(
    password_reset: PasswordResetRequests, settings: Settings
) -> None:
    settings.ALLOWED_HOSTS = ["*"]
    settings.FRONTEND_URL = "https://app.dabubble.example"
    UserFactory.create(email=ADA_EMAIL)
    browser = browser_with_csrf_cookie()
    browser.credentials(HTTP_HOST="attacker.example")

    password_reset.ask_for_link(browser, ADA_EMAIL)

    assert "attacker.example" not in reset_link()


def test_email_is_matched_ignoring_case_and_surrounding_spaces(
    password_reset: PasswordResetRequests,
) -> None:
    UserFactory.create(email=ADA_EMAIL)

    password_reset.ask_for_link(browser_with_csrf_cookie(), "  ADA@Example.com ")

    assert subjects_sent_to(ADA_EMAIL) == [RESET_SUBJECT]


def test_unknown_email_gets_the_same_answer_and_no_email(
    password_reset: PasswordResetRequests,
) -> None:
    UserFactory.create(email=ADA_EMAIL)

    response = password_reset.ask_for_link(browser_with_csrf_cookie(), "grace@example.com")

    assert response.status_code == HTTPStatus.ACCEPTED
    assert mail.outbox == []


def test_unverified_account_gets_the_verification_email_again(
    password_reset: PasswordResetRequests,
) -> None:
    UserFactory.create(email=ADA_EMAIL, is_active=False, email_verified_at=None)

    response = password_reset.ask_for_link(browser_with_csrf_cookie(), ADA_EMAIL)

    assert response.status_code == HTTPStatus.ACCEPTED
    assert subjects_sent_to(ADA_EMAIL) == [VERIFY_SUBJECT]


def test_google_account_without_password_is_told_to_sign_in_with_google(
    password_reset: PasswordResetRequests,
) -> None:
    GoogleUserFactory.create(google_email=ADA_EMAIL)

    password_reset.ask_for_link(browser_with_csrf_cookie(), ADA_EMAIL)

    assert subjects_sent_to(ADA_EMAIL) == [GOOGLE_HINT_SUBJECT]
    assert "/reset-password?" not in str(mail.outbox[-1].body)


def test_email_account_sharing_the_email_with_a_google_account_gets_only_a_reset_link(
    password_reset: PasswordResetRequests,
) -> None:
    UserFactory.create(email=ADA_EMAIL)
    GoogleUserFactory.create(google_email=ADA_EMAIL)

    password_reset.ask_for_link(browser_with_csrf_cookie(), ADA_EMAIL)

    assert subjects_sent_to(ADA_EMAIL) == [RESET_SUBJECT]


def test_deactivated_account_gets_no_email(password_reset: PasswordResetRequests) -> None:
    UserFactory.create(email=ADA_EMAIL, is_active=False)

    response = password_reset.ask_for_link(browser_with_csrf_cookie(), ADA_EMAIL)

    assert response.status_code == HTTPStatus.ACCEPTED
    assert mail.outbox == []


def test_guest_gets_no_email(password_reset: PasswordResetRequests) -> None:
    guest = GuestFactory.create()

    response = password_reset.ask_for_link(browser_with_csrf_cookie(), guest.contact_email)

    assert response.status_code == HTTPStatus.ACCEPTED
    assert mail.outbox == []


def test_malformed_email_is_a_field_error(password_reset: PasswordResetRequests) -> None:
    response = password_reset.ask_for_link(browser_with_csrf_cookie(), "not-an-email")

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "email" in response.json()


def test_asking_without_csrf_token_is_refused(password_reset: PasswordResetRequests) -> None:
    UserFactory.create(email=ADA_EMAIL)

    response = password_reset.ask_for_link(browser_without_csrf_cookie(), ADA_EMAIL)

    assert response.status_code == HTTPStatus.FORBIDDEN
    assert response.json() == {"detail": CSRF_CHECK_FAILED}
    assert mail.outbox == []


def test_asking_is_rate_limited_per_ip_address(
    password_reset: PasswordResetRequests, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ScopedRateThrottle, "THROTTLE_RATES", {"password_reset": "1/hour"})
    browser = browser_with_csrf_cookie()

    statuses = [
        password_reset.ask_for_link(browser, email).status_code
        for email in ("ada@example.com", "grace@example.com")
    ]

    assert statuses == [HTTPStatus.ACCEPTED, HTTPStatus.TOO_MANY_REQUESTS]


def test_asking_is_rate_limited_per_email_address(
    password_reset: PasswordResetRequests, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        PasswordResetEmailRateThrottle, "THROTTLE_RATES", {"password_reset_email": "1/hour"}
    )
    browser = browser_with_csrf_cookie()

    statuses = [
        password_reset.ask_for_link(browser, email).status_code
        for email in ("ada@example.com", " ADA@example.com", "grace@example.com")
    ]

    assert statuses == [
        HTTPStatus.ACCEPTED,
        HTTPStatus.TOO_MANY_REQUESTS,
        HTTPStatus.ACCEPTED,
    ]
