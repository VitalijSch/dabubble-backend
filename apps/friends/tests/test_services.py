import pytest

from apps.friends.services import (
    AlreadyFriendsError,
    AlreadyInvitedError,
    InvitingYourselfError,
    NoAccountToInviteError,
    invite_friend,
)
from apps.users.tests.factories import GoogleUserFactory, GuestFactory, UserFactory

from .factories import FriendshipFactory, InvitationFactory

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


def test_inviting_an_email_without_an_account_fails() -> None:
    ada = UserFactory.create()

    with pytest.raises(NoAccountToInviteError):
        invite_friend(ada, "nobody@example.com")


def test_inviting_a_guest_fails() -> None:
    ada = UserFactory.create()
    guest = GuestFactory.create()

    with pytest.raises(NoAccountToInviteError):
        invite_friend(ada, guest.contact_email)


def test_inviting_a_deactivated_account_fails() -> None:
    ada = UserFactory.create()
    grace = UserFactory.create(is_active=False)

    with pytest.raises(NoAccountToInviteError):
        invite_friend(ada, grace.contact_email)


def test_inviting_an_unfinished_sign_up_fails() -> None:
    ada = UserFactory.create()
    grace = UserFactory.create(is_active=False, email_verified_at=None)

    with pytest.raises(NoAccountToInviteError):
        invite_friend(ada, grace.contact_email)


def test_user_cannot_invite_themselves() -> None:
    ada = UserFactory.create(email="ada@example.com")

    with pytest.raises(InvitingYourselfError):
        invite_friend(ada, "ada@example.com")


def test_shared_address_invitation_goes_to_the_email_account() -> None:
    ada = UserFactory.create()
    GoogleUserFactory.create(google_email="grace@example.com")
    grace = UserFactory.create(email="grace@example.com")

    invitation = invite_friend(ada, "grace@example.com")

    assert invitation.invitee == grace


def test_inviting_the_same_person_twice_fails() -> None:
    ada = UserFactory.create()
    grace = UserFactory.create(email="grace@example.com")
    InvitationFactory.create(inviter=ada, invitee=grace)

    with pytest.raises(AlreadyInvitedError):
        invite_friend(ada, "grace@example.com")


def test_inviting_a_friend_fails() -> None:
    ada = UserFactory.create()
    grace = UserFactory.create(email="grace@example.com")
    FriendshipFactory.create(inviter=ada, invitee=grace)

    with pytest.raises(AlreadyFriendsError):
        invite_friend(ada, "grace@example.com")


def test_inviting_a_friend_who_sent_the_first_invitation_fails() -> None:
    ada = UserFactory.create()
    grace = UserFactory.create(email="grace@example.com")
    FriendshipFactory.create(inviter=grace, invitee=ada)

    with pytest.raises(AlreadyFriendsError):
        invite_friend(ada, "grace@example.com")
