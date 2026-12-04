import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext

from apps.friends.models import Friendship
from apps.friends.selectors import visible_users
from apps.friends.services import NotFriendsError, unfriend
from apps.users.tests.factories import UserFactory

from .factories import FriendshipFactory, InvitationFactory
from .locks import is_lock_on_users

pytestmark = pytest.mark.django_db

NO_SUCH_USER = 999_999


def test_unfriending_a_friend_you_invited_hides_both_from_each_other() -> None:
    ada, grace = UserFactory.create_batch(2)
    FriendshipFactory.create(inviter=ada, invitee=grace)

    unfriend(ada, grace.pk)

    assert list(visible_users(ada)) == []
    assert list(visible_users(grace)) == []


def test_unfriending_a_friend_who_invited_you_hides_both_from_each_other() -> None:
    ada, grace = UserFactory.create_batch(2)
    FriendshipFactory.create(inviter=grace, invitee=ada)

    unfriend(ada, grace.pk)

    assert list(visible_users(ada)) == []
    assert list(visible_users(grace)) == []


def test_unfriending_deletes_the_friendship_so_either_can_invite_again() -> None:
    ada, grace = UserFactory.create_batch(2)
    FriendshipFactory.create(inviter=ada, invitee=grace)

    unfriend(ada, grace.pk)

    assert not Friendship.objects.between(ada, grace).exists()


def test_stranger_cannot_be_unfriended() -> None:
    with pytest.raises(NotFriendsError):
        unfriend(UserFactory.create(), UserFactory.create().pk)


def test_waiting_invitation_is_not_removed_by_unfriending() -> None:
    ada, grace = UserFactory.create_batch(2)
    invitation = InvitationFactory.create(inviter=ada, invitee=grace)

    with pytest.raises(NotFriendsError):
        unfriend(ada, grace.pk)

    assert Friendship.objects.filter(pk=invitation.pk).exists()


def test_user_cannot_unfriend_themselves() -> None:
    ada = UserFactory.create()

    with pytest.raises(NotFriendsError):
        unfriend(ada, ada.pk)


def test_user_that_does_not_exist_cannot_be_unfriended() -> None:
    with pytest.raises(NotFriendsError):
        unfriend(UserFactory.create(), NO_SUCH_USER)


def test_unfriending_locks_both_users_like_sending_does() -> None:
    ada, grace = UserFactory.create_batch(2)
    FriendshipFactory.create(inviter=ada, invitee=grace)

    with CaptureQueriesContext(connection) as queries:
        unfriend(ada, grace.pk)

    assert any(is_lock_on_users(query["sql"]) for query in queries.captured_queries)
