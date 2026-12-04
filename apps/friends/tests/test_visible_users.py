import pytest
from pytest_django import DjangoAssertNumQueries

from apps.friends.selectors import visible_users
from apps.users.tests.factories import UserFactory

from .factories import FriendshipFactory, InvitationFactory

pytestmark = pytest.mark.django_db


def test_user_sees_friends_whoever_sent_the_invitation() -> None:
    ada, grace, linus = UserFactory.create_batch(3)
    FriendshipFactory.create(inviter=ada, invitee=grace)
    FriendshipFactory.create(inviter=linus, invitee=ada)

    assert set(visible_users(ada)) == {grace, linus}


def test_user_does_not_see_people_whose_invitation_waits() -> None:
    ada, grace, linus = UserFactory.create_batch(3)
    InvitationFactory.create(inviter=ada, invitee=grace)
    InvitationFactory.create(inviter=linus, invitee=ada)

    assert list(visible_users(ada)) == []


def test_user_does_not_see_friends_of_friends() -> None:
    ada, grace, linus = UserFactory.create_batch(3)
    FriendshipFactory.create(inviter=ada, invitee=grace)
    FriendshipFactory.create(inviter=grace, invitee=linus)

    assert list(visible_users(ada)) == [grace]


def test_user_does_not_see_themselves() -> None:
    ada = UserFactory.create()
    FriendshipFactory.create(inviter=ada)

    assert ada not in visible_users(ada)


def test_deactivated_friend_is_not_visible() -> None:
    ada = UserFactory.create()
    FriendshipFactory.create(inviter=ada, invitee=UserFactory.create(is_active=False))

    assert list(visible_users(ada)) == []


def test_friends_are_sorted_by_name() -> None:
    ada = UserFactory.create()
    zoe = UserFactory.create(full_name="Zoe Zuse")
    bea = UserFactory.create(full_name="Bea Babbage")
    FriendshipFactory.create(inviter=ada, invitee=zoe)
    FriendshipFactory.create(inviter=bea, invitee=ada)

    assert list(visible_users(ada)) == [bea, zoe]


def test_friends_are_found_in_one_query(
    django_assert_num_queries: DjangoAssertNumQueries,
) -> None:
    ada = UserFactory.create()
    FriendshipFactory.create_batch(3, inviter=ada)
    FriendshipFactory.create_batch(3, invitee=ada)

    with django_assert_num_queries(1):
        list(visible_users(ada))
