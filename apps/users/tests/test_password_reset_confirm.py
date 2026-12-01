from http import HTTPStatus

import pytest

from .factories import DEFAULT_PASSWORD, UserFactory
from .log_in import (
    ADA_EMAIL,
    CSRF_CHECK_FAILED,
    browser_with_csrf_cookie,
    browser_without_csrf_cookie,
    current_user,
    log_in,
    login_form,
)
from .password_reset import (
    NEW_PASSWORD,
    PASSWORD_CHANGED_SUBJECT,
    RESET_SUBJECT,
    PasswordResetRequests,
    can_log_in_with,
    reset_link_query,
    subjects_sent_to,
)

pytestmark = pytest.mark.django_db


def test_new_password_replaces_the_old_one(
    password_reset: PasswordResetRequests, ada_reset_link: dict[str, str]
) -> None:
    response = password_reset.set_new_password(browser_with_csrf_cookie(), ada_reset_link)

    assert response.status_code == HTTPStatus.NO_CONTENT
    assert can_log_in_with(NEW_PASSWORD)
    assert not can_log_in_with(DEFAULT_PASSWORD)


def test_setting_a_new_password_does_not_log_in(
    password_reset: PasswordResetRequests, ada_reset_link: dict[str, str]
) -> None:
    browser = browser_with_csrf_cookie()

    password_reset.set_new_password(browser, ada_reset_link)

    assert current_user(browser).status_code == HTTPStatus.FORBIDDEN


def test_setting_a_new_password_logs_out_every_other_session(
    password_reset: PasswordResetRequests,
) -> None:
    UserFactory.create(email=ADA_EMAIL)
    logged_in_elsewhere = browser_with_csrf_cookie()
    log_in(logged_in_elsewhere, login_form())
    password_reset.ask_for_link(browser_with_csrf_cookie(), ADA_EMAIL)

    password_reset.set_new_password(browser_with_csrf_cookie(), reset_link_query())

    assert current_user(logged_in_elsewhere).status_code == HTTPStatus.FORBIDDEN


def test_owner_is_told_that_the_password_changed(
    password_reset: PasswordResetRequests, ada_reset_link: dict[str, str]
) -> None:
    password_reset.set_new_password(browser_with_csrf_cookie(), ada_reset_link)

    assert subjects_sent_to(ADA_EMAIL) == [RESET_SUBJECT, PASSWORD_CHANGED_SUBJECT]


def test_missing_fields_are_field_errors(password_reset: PasswordResetRequests) -> None:
    response = password_reset.set_new_password(browser_with_csrf_cookie(), {}, "")

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert {"uid", "token", "new_password"} <= response.json().keys()


def test_weak_password_is_a_field_error_and_keeps_the_link_usable(
    password_reset: PasswordResetRequests, ada_reset_link: dict[str, str]
) -> None:
    response = password_reset.set_new_password(browser_with_csrf_cookie(), ada_reset_link, "123")

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "new_password" in response.json()
    assert password_reset.check_link(browser_with_csrf_cookie(), ada_reset_link).status_code == (
        HTTPStatus.NO_CONTENT
    )


def test_password_like_the_users_name_is_refused(
    password_reset: PasswordResetRequests, ada_reset_link: dict[str, str]
) -> None:
    response = password_reset.set_new_password(
        browser_with_csrf_cookie(), ada_reset_link, "AdaLovelace"
    )

    assert response.json() == {"new_password": ["Das Passwort ist deinem Namen zu ähnlich."]}


def test_setting_a_password_without_csrf_token_is_refused(
    password_reset: PasswordResetRequests, ada_reset_link: dict[str, str]
) -> None:
    response = password_reset.set_new_password(browser_without_csrf_cookie(), ada_reset_link)

    assert response.status_code == HTTPStatus.FORBIDDEN
    assert response.json() == {"detail": CSRF_CHECK_FAILED}
    assert can_log_in_with(DEFAULT_PASSWORD)
