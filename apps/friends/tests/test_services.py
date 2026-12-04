import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext

from apps.friends.models import Friendship
from apps.friends.services import (
    AlreadyFriendsError,
    AlreadyInvitedError,
    GuestsCannotInviteError,
    InvitingYourselfError,
    NoAccountToInviteError,
    send_or_accept_invitation,
)
from apps.users.tests.factories import GoogleUserFactory, GuestFactory, UserFactory

from .factories import FriendshipFactory, InvitationFactory

pytestmark = pytest.mark.django_db


def test_invitation_goes_to_the_account_with_that_email() -> None:
    ada = UserFactory.create()
    grace = UserFactory.create(email="grace@example.com")

    invitation = send_or_accept_invitation(ada, "grace@example.com")

    assert invitation.inviter == ada
    assert invitation.invitee == grace


def test_invitation_goes_to_a_google_account_by_its_google_email() -> None:
    ada = UserFactory.create()
    grace = GoogleUserFactory.create(google_email="grace@gmail.com")

    invitation = send_or_accept_invitation(ada, "grace@gmail.com")

    assert invitation.invitee == grace


def test_invitation_finds_the_account_whatever_the_letter_case() -> None:
    ada = UserFactory.create()
    grace = UserFactory.create(email="grace@example.com")

    invitation = send_or_accept_invitation(ada, " Grace@Example.COM ")

    assert invitation.invitee == grace


def test_new_invitation_waits_for_the_invitee_to_accept() -> None:
    ada = UserFactory.create()
    UserFactory.create(email="grace@example.com")

    invitation = send_or_accept_invitation(ada, "grace@example.com")

    assert invitation.accepted_at is None


def test_inviting_an_email_without_an_account_fails() -> None:
    ada = UserFactory.create()

    with pytest.raises(NoAccountToInviteError):
        send_or_accept_invitation(ada, "nobody@example.com")


def test_inviting_a_guest_fails() -> None:
    ada = UserFactory.create()
    guest = GuestFactory.create()

    with pytest.raises(NoAccountToInviteError):
        send_or_accept_invitation(ada, guest.contact_email)


def test_inviting_a_deactivated_account_fails() -> None:
    ada = UserFactory.create()
    grace = UserFactory.create(is_active=False)

    with pytest.raises(NoAccountToInviteError):
        send_or_accept_invitation(ada, grace.contact_email)


def test_inviting_an_unfinished_sign_up_fails() -> None:
    ada = UserFactory.create()
    grace = UserFactory.create(is_active=False, email_verified_at=None)

    with pytest.raises(NoAccountToInviteError):
        send_or_accept_invitation(ada, grace.contact_email)


def test_user_cannot_invite_themselves() -> None:
    ada = UserFactory.create(email="ada@example.com")

    with pytest.raises(InvitingYourselfError):
        send_or_accept_invitation(ada, "ada@example.com")


def test_shared_address_invitation_goes_to_the_email_account() -> None:
    ada = UserFactory.create()
    GoogleUserFactory.create(google_email="grace@example.com")
    grace = UserFactory.create(email="grace@example.com")

    invitation = send_or_accept_invitation(ada, "grace@example.com")

    assert invitation.invitee == grace


def test_inviting_the_same_person_twice_fails() -> None:
    ada = UserFactory.create()
    grace = UserFactory.create(email="grace@example.com")
    InvitationFactory.create(inviter=ada, invitee=grace)

    with pytest.raises(AlreadyInvitedError):
        send_or_accept_invitation(ada, "grace@example.com")


def test_inviting_a_friend_fails() -> None:
    ada = UserFactory.create()
    grace = UserFactory.create(email="grace@example.com")
    FriendshipFactory.create(inviter=ada, invitee=grace)

    with pytest.raises(AlreadyFriendsError):
        send_or_accept_invitation(ada, "grace@example.com")


def test_inviting_a_friend_who_sent_the_first_invitation_fails() -> None:
    ada = UserFactory.create()
    grace = UserFactory.create(email="grace@example.com")
    FriendshipFactory.create(inviter=grace, invitee=ada)

    with pytest.raises(AlreadyFriendsError):
        send_or_accept_invitation(ada, "grace@example.com")


def test_inviting_someone_who_invited_you_accepts_their_invitation() -> None:
    ada = UserFactory.create()
    grace = UserFactory.create(email="grace@example.com")
    InvitationFactory.create(inviter=grace, invitee=ada)

    friendship = send_or_accept_invitation(ada, "grace@example.com")

    assert friendship.inviter == grace
    assert friendship.accepted_at is not None


def test_inviting_someone_who_invited_you_creates_no_second_invitation() -> None:
    ada = UserFactory.create()
    grace = UserFactory.create(email="grace@example.com")
    InvitationFactory.create(inviter=grace, invitee=ada)

    send_or_accept_invitation(ada, "grace@example.com")

    assert Friendship.objects.count() == 1


def test_sending_an_invitation_locks_both_users_so_crossing_invitations_wait() -> None:
    ada = UserFactory.create()
    UserFactory.create(email="grace@example.com")

    with CaptureQueriesContext(connection) as queries:
        send_or_accept_invitation(ada, "grace@example.com")

    assert any(is_lock_on_users(query["sql"]) for query in queries.captured_queries)


def is_lock_on_users(sql: str) -> bool:
    return '"users_user"' in sql and sql.endswith("FOR UPDATE")


def test_guest_cannot_send_an_invitation() -> None:
    guest = GuestFactory.create()
    UserFactory.create(email="grace@example.com")

    with pytest.raises(GuestsCannotInviteError):
        send_or_accept_invitation(guest, "grace@example.com")
