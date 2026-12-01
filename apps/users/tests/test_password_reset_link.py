from datetime import timedelta
from http import HTTPStatus

import pytest
from django.conf import settings
from django.core import mail
from rest_framework.throttling import ScopedRateThrottle

from apps.users.models import User
from apps.users.tokens import password_reset_token

from .factories import DEFAULT_PASSWORD
from .log_in import (
    ADA_EMAIL,
    browser_with_csrf_cookie,
    log_in,
    login_form,
)
from .password_reset import (
    NEW_PASSWORD,
    PasswordResetRequests,
    can_log_in_with,
    move_clock_of_reset_links_to,
)
from .sign_up import LINK_UNUSABLE

pytestmark = pytest.mark.django_db


def test_fresh_link_passes_the_check(
    password_reset: PasswordResetRequests, ada_reset_link: dict[str, str]
) -> None:
    response = password_reset.check_link(browser_with_csrf_cookie(), ada_reset_link)

    assert response.status_code == HTTPStatus.NO_CONTENT


def test_checking_a_link_does_not_use_it_up(
    password_reset: PasswordResetRequests, ada_reset_link: dict[str, str]
) -> None:
    password_reset.check_link(browser_with_csrf_cookie(), ada_reset_link)

    response = password_reset.set_new_password(browser_with_csrf_cookie(), ada_reset_link)

    assert response.status_code == HTTPStatus.NO_CONTENT


def test_logging_in_makes_an_earlier_link_unusable(
    password_reset: PasswordResetRequests, ada_reset_link: dict[str, str]
) -> None:
    log_in(browser_with_csrf_cookie(), login_form())

    response = password_reset.check_link(browser_with_csrf_cookie(), ada_reset_link)

    assert response.json() == {"detail": LINK_UNUSABLE}


def test_link_works_only_once(
    password_reset: PasswordResetRequests, ada_reset_link: dict[str, str]
) -> None:
    password_reset.set_new_password(browser_with_csrf_cookie(), ada_reset_link)

    response = password_reset.set_new_password(
        browser_with_csrf_cookie(), ada_reset_link, "an0ther-fresh-password"
    )

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json() == {"detail": LINK_UNUSABLE}
    assert can_log_in_with(NEW_PASSWORD)


def test_link_still_works_just_before_one_hour(
    password_reset: PasswordResetRequests,
    ada_reset_link: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    link_lifetime = settings.PASSWORD_RESET_LINK_LIFETIME
    move_clock_of_reset_links_to(password_reset_token._now() + link_lifetime, monkeypatch)

    response = password_reset.check_link(browser_with_csrf_cookie(), ada_reset_link)

    assert response.status_code == HTTPStatus.NO_CONTENT


def test_link_expires_after_one_hour(
    password_reset: PasswordResetRequests,
    ada_reset_link: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    just_after_expiry = (
        password_reset_token._now() + settings.PASSWORD_RESET_LINK_LIFETIME + timedelta(seconds=1)
    )
    move_clock_of_reset_links_to(just_after_expiry, monkeypatch)

    response = password_reset.set_new_password(browser_with_csrf_cookie(), ada_reset_link)

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json() == {"detail": LINK_UNUSABLE}
    assert can_log_in_with(DEFAULT_PASSWORD)


def test_link_stops_working_when_the_account_is_deactivated(
    password_reset: PasswordResetRequests, ada_reset_link: dict[str, str]
) -> None:
    User.objects.filter(email=ADA_EMAIL).update(is_active=False)

    response = password_reset.set_new_password(browser_with_csrf_cookie(), ada_reset_link)

    assert response.json() == {"detail": LINK_UNUSABLE}


@pytest.mark.parametrize(
    "broken_query",
    [
        {"uid": "MQ", "token": "wrong-token"},
        {"uid": "not-base64!", "token": "wrong-token"},
        {"uid": "OTk5OTk", "token": "wrong-token"},
    ],
    ids=["wrong token", "uid not base64", "unknown user"],
)
def test_broken_link_is_rejected(
    password_reset: PasswordResetRequests, broken_query: dict[str, str]
) -> None:
    check = password_reset.check_link(browser_with_csrf_cookie(), broken_query)
    confirm = password_reset.set_new_password(browser_with_csrf_cookie(), broken_query)

    assert check.json() == {"detail": LINK_UNUSABLE}
    assert confirm.json() == {"detail": LINK_UNUSABLE}


def test_reset_links_are_rate_limited(
    password_reset: PasswordResetRequests, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ScopedRateThrottle, "THROTTLE_RATES", {"password_reset_link": "1/hour"})
    browser = browser_with_csrf_cookie()
    no_link = {"uid": "MQ", "token": "wrong-token"}

    statuses = [
        password_reset.check_link(browser, no_link).status_code,
        password_reset.set_new_password(browser, no_link).status_code,
    ]

    assert statuses == [HTTPStatus.BAD_REQUEST, HTTPStatus.TOO_MANY_REQUESTS]
    assert mail.outbox == []
