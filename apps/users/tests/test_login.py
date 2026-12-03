from http import HTTPStatus

import pytest
from rest_framework.throttling import ScopedRateThrottle

from apps.users.throttling import LoginEmailRateThrottle

from .factories import GoogleUserFactory, UserFactory
from .log_in import (
    ADA_EMAIL,
    CSRF_CHECK_FAILED,
    EMAIL_NOT_VERIFIED,
    WRONG_CREDENTIALS,
    browser_with_csrf_cookie,
    browser_without_csrf_cookie,
    csrf_token_of,
    current_user,
    fetch_csrf_cookie,
    log_in,
    log_in_without_csrf_token,
    login_form,
    session_id_of,
)

pytestmark = pytest.mark.django_db


def test_csrf_endpoint_sets_the_csrf_cookie() -> None:
    browser = browser_without_csrf_cookie()

    response = fetch_csrf_cookie(browser)

    assert response.status_code == HTTPStatus.NO_CONTENT
    assert csrf_token_of(browser)


def test_right_password_logs_in_and_answers_with_the_user() -> None:
    UserFactory.create(email=ADA_EMAIL, full_name="Ada Lovelace")
    browser = browser_with_csrf_cookie()

    response = log_in(browser, login_form())

    assert response.status_code == HTTPStatus.OK
    assert response.json()["email"] == ADA_EMAIL
    assert response.json()["full_name"] == "Ada Lovelace"
    assert current_user(browser).status_code == HTTPStatus.OK


def test_email_is_matched_ignoring_case_and_surrounding_spaces() -> None:
    UserFactory.create(email=ADA_EMAIL)

    response = log_in(browser_with_csrf_cookie(), login_form(email="  ADA@Example.com "))

    assert response.status_code == HTTPStatus.OK


@pytest.mark.parametrize(
    ("account", "form"),
    [
        ({"email": ADA_EMAIL}, login_form(password="wrong-password")),
        ({"email": "grace@example.com"}, login_form()),
        ({"email": ADA_EMAIL, "is_active": False}, login_form()),
    ],
    ids=["wrong password", "unknown email", "deactivated account"],
)
def test_failed_login_gives_the_same_message_for_every_reason(
    account: dict[str, object], form: dict[str, str]
) -> None:
    UserFactory.create(**account)
    browser = browser_with_csrf_cookie()

    response = log_in(browser, form)

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json() == {"detail": WRONG_CREDENTIALS}
    assert current_user(browser).status_code == HTTPStatus.FORBIDDEN


def test_unverified_account_with_the_right_password_is_asked_to_verify_first() -> None:
    UserFactory.create(email=ADA_EMAIL, is_active=False, email_verified_at=None)
    browser = browser_with_csrf_cookie()

    response = log_in(browser, login_form())

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json() == {"detail": EMAIL_NOT_VERIFIED}
    assert current_user(browser).status_code == HTTPStatus.FORBIDDEN


def test_unverified_account_with_a_wrong_password_gets_the_generic_message() -> None:
    UserFactory.create(email=ADA_EMAIL, is_active=False, email_verified_at=None)

    response = log_in(browser_with_csrf_cookie(), login_form(password="wrong-password"))

    assert response.json() == {"detail": WRONG_CREDENTIALS}


def test_missing_fields_are_field_errors() -> None:
    response = log_in(browser_with_csrf_cookie(), {})

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert {"email", "password"} <= response.json().keys()


def test_malformed_email_is_a_field_error() -> None:
    response = log_in(browser_with_csrf_cookie(), login_form(email="not-an-email"))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "email" in response.json()


def test_login_without_csrf_cookie_is_refused() -> None:
    UserFactory.create(email=ADA_EMAIL)
    browser = browser_without_csrf_cookie()

    response = log_in(browser, login_form())

    assert response.status_code == HTTPStatus.FORBIDDEN
    assert response.json() == {"detail": CSRF_CHECK_FAILED}
    assert current_user(browser).status_code == HTTPStatus.FORBIDDEN


def test_login_without_csrf_header_is_refused() -> None:
    UserFactory.create(email=ADA_EMAIL)

    response = log_in_without_csrf_token(browser_with_csrf_cookie(), login_form())

    assert response.json() == {"detail": CSRF_CHECK_FAILED}


def test_login_replaces_a_session_that_existed_before() -> None:
    UserFactory.create(email=ADA_EMAIL)
    browser = browser_with_csrf_cookie()
    browser.session.save()
    planted_session_id = session_id_of(browser)

    log_in(browser, login_form())

    assert session_id_of(browser) != planted_session_id


def test_login_changes_the_csrf_token() -> None:
    UserFactory.create(email=ADA_EMAIL)
    browser = browser_with_csrf_cookie()
    token_before_login = csrf_token_of(browser)

    log_in(browser, login_form())

    assert csrf_token_of(browser) != token_before_login


def test_login_is_rate_limited_per_ip_address(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ScopedRateThrottle, "THROTTLE_RATES", {"login": "1/hour"})
    browser = browser_with_csrf_cookie()

    statuses = [
        log_in(browser, login_form(email=email)).status_code
        for email in ("ada@example.com", "grace@example.com")
    ]

    assert statuses == [HTTPStatus.BAD_REQUEST, HTTPStatus.TOO_MANY_REQUESTS]


def test_forwarded_for_header_does_not_escape_the_ip_rate_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ScopedRateThrottle, "THROTTLE_RATES", {"login": "1/hour"})
    browser = browser_with_csrf_cookie()

    statuses = []
    for faked_address in ("203.0.113.1", "203.0.113.2"):
        browser.credentials(HTTP_X_FORWARDED_FOR=faked_address)
        statuses.append(log_in(browser, login_form()).status_code)

    assert statuses == [HTTPStatus.BAD_REQUEST, HTTPStatus.TOO_MANY_REQUESTS]


def test_login_is_rate_limited_per_email_address(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(LoginEmailRateThrottle, "THROTTLE_RATES", {"login_email": "1/hour"})
    browser = browser_with_csrf_cookie()

    statuses = [
        log_in(browser, login_form(email=email)).status_code
        for email in ("ada@example.com", " ADA@example.com", "grace@example.com")
    ]

    assert statuses == [
        HTTPStatus.BAD_REQUEST,
        HTTPStatus.TOO_MANY_REQUESTS,
        HTTPStatus.BAD_REQUEST,
    ]


def test_email_of_a_google_account_cannot_log_in_with_a_password() -> None:
    GoogleUserFactory.create(google_email=ADA_EMAIL)

    response = log_in(browser_with_csrf_cookie(), login_form())

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert WRONG_CREDENTIALS in str(response.json())
