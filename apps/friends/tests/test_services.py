import pytest

from apps.friends.services import invite_friend
from apps.users.tests.factories import GoogleUserFactory, UserFactory

pytestmark = pytest.mark.django_db


def test_invitation_goes_to_the_account_with_that_email() -> None:
    ada = UserFactory.create()
    grace = UserFactory.create(email="grace@example.com")

    invitation = invite_friend(ada, "grace@example.com")

    assert invitation.inviter == ada
    assert invitation.invitee == grace


def test_invitation_goes_to_a_google_account_by_its_google_email() -> None:
    ada = UserFactory.create()
    grace = GoogleUserFactory.create(google_email="grace@gmail.com")

    invitation = invite_friend(ada, "grace@gmail.com")

    assert invitation.invitee == grace


def test_invitation_finds_the_account_whatever_the_letter_case() -> None:
    ada = UserFactory.create()
    grace = UserFactory.create(email="grace@example.com")

    invitation = invite_friend(ada, " Grace@Example.COM ")

    assert invitation.invitee == grace


def test_new_invitation_waits_for_the_invitee_to_accept() -> None:
    ada = UserFactory.create()
    UserFactory.create(email="grace@example.com")

    invitation = invite_friend(ada, "grace@example.com")

    assert invitation.accepted_at is None
