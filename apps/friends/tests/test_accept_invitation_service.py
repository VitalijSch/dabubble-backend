import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext

from apps.friends.models import Friendship
from apps.friends.services import InvitationNotFoundError, accept_invitation
from apps.users.tests.factories import UserFactory

from .factories import FriendshipFactory, InvitationFactory
from .locks import is_lock_on_users

pytestmark = pytest.mark.django_db

NO_SUCH_INVITATION = 999_999


def test_invitee_accepting_makes_both_friends() -> None:
    ada, grace = UserFactory.create_batch(2)
    invitation = InvitationFactory.create(inviter=grace, invitee=ada)

    accept_invitation(ada, invitation.pk)

    assert Friendship.objects.between(ada, grace).accepted().exists()


def test_inviter_cannot_accept_their_own_invitation() -> None:
    ada, grace = UserFactory.create_batch(2)
    invitation = InvitationFactory.create(inviter=ada, invitee=grace)

    with pytest.raises(InvitationNotFoundError):
        accept_invitation(ada, invitation.pk)


def test_someone_else_cannot_accept_an_invitation() -> None:
    invitation = InvitationFactory.create()

    with pytest.raises(InvitationNotFoundError):
        accept_invitation(UserFactory.create(), invitation.pk)


def test_accepted_invitation_cannot_be_accepted_again() -> None:
    ada = UserFactory.create()
    friendship = FriendshipFactory.create(invitee=ada)

    with pytest.raises(InvitationNotFoundError):
        accept_invitation(ada, friendship.pk)


def test_invitation_that_does_not_exist_cannot_be_accepted() -> None:
    with pytest.raises(InvitationNotFoundError):
        accept_invitation(UserFactory.create(), NO_SUCH_INVITATION)


def test_accepting_locks_both_users_like_sending_does() -> None:
    ada = UserFactory.create()
    invitation = InvitationFactory.create(invitee=ada)

    with CaptureQueriesContext(connection) as queries:
        accept_invitation(ada, invitation.pk)

    assert any(is_lock_on_users(query["sql"]) for query in queries.captured_queries)
