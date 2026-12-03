from datetime import timedelta
from http import HTTPStatus

import pytest
from django.conf import settings
from django.utils import timezone
from pytest_django import DjangoCaptureOnCommitCallbacks
from rest_framework.test import APIClient
from rest_framework.throttling import ScopedRateThrottle

from apps.users.models import DefaultAvatar, User

from .factories import GuestFactory, UserFactory
from .log_in import (
    ADA_EMAIL,
    CSRF_CHECK_FAILED,
    browser_with_csrf_cookie,
    csrf_token_of,
    current_user,
    log_in,
    log_in_as_guest,
    log_in_as_guest_without_csrf_token,
    log_out,
    login_form,
    session_id_of,
)

pytestmark = pytest.mark.django_db

GUEST_NAME = "Gast"


def guest_id_after_logging_in(browser: APIClient) -> int:
    guest_id = log_in_as_guest(browser).json()["id"]
    assert isinstance(guest_id, int)
    return guest_id


def test_guest_login_starts_a_session_for_a_new_guest() -> None:
    browser = browser_with_csrf_cookie()

    response = log_in_as_guest(browser)

    assert response.status_code == HTTPStatus.OK
    assert response.json()["is_guest"] is True
    assert response.json()["full_name"] == GUEST_NAME
    assert response.json()["default_avatar"] == DefaultAvatar.AVATAR_0
    assert current_user(browser).json()["id"] == response.json()["id"]


def test_members_are_not_guests() -> None:
    UserFactory.create(email=ADA_EMAIL)

    response = log_in(browser_with_csrf_cookie(), login_form())

    assert response.json()["is_guest"] is False


def test_every_browser_gets_its_own_guest() -> None:
    first_guest = guest_id_after_logging_in(browser_with_csrf_cookie())
    second_guest = guest_id_after_logging_in(browser_with_csrf_cookie())

    assert first_guest != second_guest


def test_logging_in_as_guest_again_keeps_the_same_guest() -> None:
    browser = browser_with_csrf_cookie()

    first_guest = guest_id_after_logging_in(browser)
    second_guest = guest_id_after_logging_in(browser)

    assert first_guest == second_guest
    assert User.objects.filter(is_guest=True).count() == 1


def test_guest_who_logged_out_gets_a_new_guest() -> None:
    browser = browser_with_csrf_cookie()
    first_guest = guest_id_after_logging_in(browser)
    log_out(browser)

    second_guest = guest_id_after_logging_in(browser)

    assert first_guest != second_guest


def test_guest_has_no_password_to_log_in_with() -> None:
    guest_id = guest_id_after_logging_in(browser_with_csrf_cookie())

    assert not User.objects.get(pk=guest_id).has_usable_password()


def test_guest_addresses_are_on_a_domain_that_can_never_receive_email() -> None:
    guest_id = guest_id_after_logging_in(browser_with_csrf_cookie())

    assert User.objects.get(pk=guest_id).contact_email.endswith(".invalid")


def test_guest_login_replaces_the_session_of_a_logged_in_member() -> None:
    UserFactory.create(email=ADA_EMAIL)
    browser = browser_with_csrf_cookie()
    log_in(browser, login_form())
    member_session_id = session_id_of(browser)

    log_in_as_guest(browser)

    assert current_user(browser).json()["is_guest"] is True
    assert session_id_of(browser) != member_session_id


def test_guest_login_changes_the_csrf_token() -> None:
    browser = browser_with_csrf_cookie()
    token_before_login = csrf_token_of(browser)

    log_in_as_guest(browser)

    assert csrf_token_of(browser) != token_before_login


def test_guest_session_ends_when_the_guest_account_expires() -> None:
    browser = browser_with_csrf_cookie()

    guest = User.objects.get(pk=guest_id_after_logging_in(browser))

    expected_end = guest.date_joined + settings.GUEST_ACCOUNT_LIFETIME
    assert browser.session.get_expiry_date() == expected_end


def test_guest_login_deletes_expired_guests_but_nobody_else(
    django_capture_on_commit_callbacks: DjangoCaptureOnCommitCallbacks,
) -> None:
    long_ago = timezone.now() - settings.GUEST_ACCOUNT_LIFETIME - timedelta(minutes=1)
    expired_guest = GuestFactory.create(date_joined=long_ago)
    fresh_guest = GuestFactory.create()
    long_time_member = UserFactory.create(date_joined=long_ago)

    with django_capture_on_commit_callbacks(execute=True):
        log_in_as_guest(browser_with_csrf_cookie())

    remaining = set(User.objects.values_list("pk", flat=True))
    assert expired_guest.pk not in remaining
    assert {fresh_guest.pk, long_time_member.pk} <= remaining


def test_guest_login_without_csrf_token_is_refused() -> None:
    browser = browser_with_csrf_cookie()

    response = log_in_as_guest_without_csrf_token(browser)

    assert response.status_code == HTTPStatus.FORBIDDEN
    assert response.json() == {"detail": CSRF_CHECK_FAILED}
    assert not User.objects.filter(is_guest=True).exists()


def test_guest_login_is_rate_limited_per_ip_address(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ScopedRateThrottle, "THROTTLE_RATES", {"guest_login": "1/hour"})

    statuses = [log_in_as_guest(browser_with_csrf_cookie()).status_code for _ in range(2)]

    assert statuses == [HTTPStatus.OK, HTTPStatus.TOO_MANY_REQUESTS]
