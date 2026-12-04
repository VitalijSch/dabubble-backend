import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext

from apps.friends.models import Friendship
from apps.friends.services import InvitationNotFoundError, decline_or_withdraw_invitation
from apps.users.tests.factories import UserFactory

from .factories import FriendshipFactory, InvitationFactory
from .locks import is_lock_on_users

pytestmark = pytest.mark.django_db

NO_SUCH_INVITATION = 999_999


def test_invitee_declining_removes_the_invitation() -> None:
    ada = UserFactory.create()
    invitation = InvitationFactory.create(invitee=ada)

    decline_or_withdraw_invitation(ada, invitation.pk)

    assert not Friendship.objects.filter(pk=invitation.pk).exists()


def test_inviter_withdrawing_removes_the_invitation() -> None:
    ada = UserFactory.create()
    invitation = InvitationFactory.create(inviter=ada)

    decline_or_withdraw_invitation(ada, invitation.pk)

    assert not Friendship.objects.filter(pk=invitation.pk).exists()


def test_declined_person_can_be_invited_again() -> None:
    ada, grace = UserFactory.create_batch(2)
    invitation = InvitationFactory.create(inviter=grace, invitee=ada)

    decline_or_withdraw_invitation(ada, invitation.pk)

    assert InvitationFactory.create(inviter=grace, invitee=ada).accepted_at is None


def test_someone_else_cannot_remove_an_invitation() -> None:
    invitation = InvitationFactory.create()

    with pytest.raises(InvitationNotFoundError):
        decline_or_withdraw_invitation(UserFactory.create(), invitation.pk)

    assert Friendship.objects.filter(pk=invitation.pk).exists()


def test_accepted_invitation_is_not_removed_as_an_invitation() -> None:
    ada = UserFactory.create()
    friendship = FriendshipFactory.create(invitee=ada)

    with pytest.raises(InvitationNotFoundError):
        decline_or_withdraw_invitation(ada, friendship.pk)


def test_invitation_that_does_not_exist_cannot_be_removed() -> None:
    with pytest.raises(InvitationNotFoundError):
        decline_or_withdraw_invitation(UserFactory.create(), NO_SUCH_INVITATION)


def test_removing_locks_both_users_like_sending_does() -> None:
    ada = UserFactory.create()
    invitation = InvitationFactory.create(inviter=ada)

    with CaptureQueriesContext(connection) as queries:
        decline_or_withdraw_invitation(ada, invitation.pk)

    assert any(is_lock_on_users(query["sql"]) for query in queries.captured_queries)
