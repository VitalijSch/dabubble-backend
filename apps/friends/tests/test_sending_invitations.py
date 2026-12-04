from http import HTTPStatus

import pytest
from rest_framework.test import APIClient
from rest_framework.throttling import ScopedRateThrottle

from apps.users.tests.factories import GuestFactory, UserFactory
from apps.users.tests.profile import logged_in_as

from .factories import FriendshipFactory, InvitationFactory
from .invitations import GRACE_EMAIL, email_errors_of, send_invitation

pytestmark = pytest.mark.django_db


def test_new_invitation_answers_with_the_invited_person() -> None:
    grace = UserFactory.create(email=GRACE_EMAIL, full_name="Grace Hopper")

    answer = send_invitation(logged_in_as(UserFactory.create()))

    assert answer.status_code == HTTPStatus.CREATED, answer.json()
    assert answer.json()["person"]["id"] == grace.pk
    assert answer.json()["person"]["full_name"] == "Grace Hopper"
    assert answer.json()["accepted_at"] is None


def test_invited_person_is_shown_without_their_email() -> None:
    UserFactory.create(email=GRACE_EMAIL)

    answer = send_invitation(logged_in_as(UserFactory.create()))

    assert "email" not in answer.json()["person"]


def test_inviting_someone_who_invited_you_answers_with_the_new_friend() -> None:
    ada = UserFactory.create()
    grace = UserFactory.create(email=GRACE_EMAIL)
    InvitationFactory.create(inviter=grace, invitee=ada)

    answer = send_invitation(logged_in_as(ada))

    assert answer.status_code == HTTPStatus.OK, answer.json()
    assert answer.json()["person"]["id"] == grace.pk
    assert answer.json()["accepted_at"] is not None


def test_email_without_an_account_is_refused_under_the_email_field() -> None:
    answer = send_invitation(logged_in_as(UserFactory.create()), "nobody@example.com")

    assert answer.status_code == HTTPStatus.BAD_REQUEST
    assert email_errors_of(answer) == ["Wir haben kein Konto mit dieser E-Mail-Adresse gefunden."]


def test_own_email_is_refused_under_the_email_field() -> None:
    ada = UserFactory.create(email="ada@example.com")

    answer = send_invitation(logged_in_as(ada), "ada@example.com")

    assert email_errors_of(answer) == ["Du kannst dich nicht selbst einladen."]


def test_friend_is_refused_under_the_email_field() -> None:
    ada = UserFactory.create()
    FriendshipFactory.create(inviter=ada, invitee=UserFactory.create(email=GRACE_EMAIL))

    answer = send_invitation(logged_in_as(ada))

    assert email_errors_of(answer) == ["Ihr seid bereits befreundet."]


def test_second_invitation_is_refused_under_the_email_field() -> None:
    ada = UserFactory.create()
    InvitationFactory.create(inviter=ada, invitee=UserFactory.create(email=GRACE_EMAIL))

    answer = send_invitation(logged_in_as(ada))

    assert email_errors_of(answer) == ["Du hast diese Person bereits eingeladen."]


def test_malformed_email_is_refused_under_the_email_field() -> None:
    answer = send_invitation(logged_in_as(UserFactory.create()), "not-an-email")

    assert answer.status_code == HTTPStatus.BAD_REQUEST
    assert email_errors_of(answer)


def test_visitor_who_is_not_logged_in_cannot_invite() -> None:
    answer = send_invitation(APIClient())

    assert answer.status_code == HTTPStatus.FORBIDDEN


def test_guest_is_forbidden_to_invite() -> None:
    UserFactory.create(email=GRACE_EMAIL)

    answer = send_invitation(logged_in_as(GuestFactory.create()))

    assert answer.status_code == HTTPStatus.FORBIDDEN
    assert answer.json()["detail"] == "Gäste können keine Freunde einladen."


def test_sending_invitations_is_rate_limited_per_user(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ScopedRateThrottle, "THROTTLE_RATES", {"friend_invitation": "1/hour"})
    browser = logged_in_as(UserFactory.create())

    statuses = [send_invitation(browser, "nobody@example.com").status_code for _ in range(2)]

    assert statuses == [HTTPStatus.BAD_REQUEST, HTTPStatus.TOO_MANY_REQUESTS]
