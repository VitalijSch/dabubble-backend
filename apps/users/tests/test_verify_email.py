from datetime import timedelta
from http import HTTPStatus

import pytest
from django.conf import settings
from rest_framework.throttling import ScopedRateThrottle

from apps.users.models import User
from apps.users.tokens import email_verification_token

from .sign_up import (
    LINK_UNUSABLE,
    SignUpRequests,
    sign_up_form,
    verification_link_query,
    verify_email,
)

pytestmark = pytest.mark.django_db


@pytest.fixture
def link_query(sign_up: SignUpRequests) -> dict[str, str]:
    sign_up(sign_up_form())
    return verification_link_query()


def is_ada_active() -> bool:
    return User.objects.get(email="ada@example.com").is_active


def test_verification_link_activates_the_account(link_query: dict[str, str]) -> None:
    response = verify_email(link_query)

    assert response.status_code == HTTPStatus.NO_CONTENT
    user = User.objects.get(email="ada@example.com")
    assert user.is_active
    assert user.email_verified_at is not None


def test_verification_link_works_only_once(link_query: dict[str, str]) -> None:
    verify_email(link_query)

    response = verify_email(link_query)

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json() == {"detail": LINK_UNUSABLE}


def test_verification_link_stops_working_after_deactivation(link_query: dict[str, str]) -> None:
    verify_email(link_query)
    User.objects.filter(email="ada@example.com").update(is_active=False)

    response = verify_email(link_query)

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert not is_ada_active()


def test_verification_link_still_works_at_the_end_of_its_lifetime(
    link_query: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    last_moment = email_verification_token._now() + settings.EMAIL_VERIFICATION_LINK_LIFETIME
    monkeypatch.setattr(email_verification_token, "_now", lambda: last_moment)

    response = verify_email(link_query)

    assert response.status_code == HTTPStatus.NO_CONTENT


def test_expired_verification_link_is_rejected(
    link_query: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    link_lifetime = settings.EMAIL_VERIFICATION_LINK_LIFETIME
    just_after_expiry = email_verification_token._now() + link_lifetime + timedelta(seconds=1)
    monkeypatch.setattr(email_verification_token, "_now", lambda: just_after_expiry)

    response = verify_email(link_query)

    assert response.json() == {"detail": LINK_UNUSABLE}
    assert not is_ada_active()


@pytest.mark.parametrize(
    "broken_query",
    [
        {"uid": "MQ", "token": "wrong-token"},
        {"uid": "not-base64!", "token": "wrong-token"},
        {"uid": "OTk5OTk", "token": "wrong-token"},
        {},
    ],
    ids=["wrong token", "uid not base64", "unknown user", "nothing sent"],
)
def test_broken_verification_link_is_rejected(
    sign_up: SignUpRequests, broken_query: dict[str, str]
) -> None:
    sign_up(sign_up_form())

    response = verify_email(broken_query)

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert not is_ada_active()


def test_verification_is_rate_limited(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ScopedRateThrottle, "THROTTLE_RATES", {"verify_email": "1/hour"})

    statuses = [verify_email({}).status_code for _ in range(2)]

    assert statuses == [HTTPStatus.BAD_REQUEST, HTTPStatus.TOO_MANY_REQUESTS]
