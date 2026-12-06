import pytest
from pytest_django import DjangoAssertNumQueries

from apps.friends.selectors import friends_list, received_invitations, sent_invitations
from apps.presence.services import open_connection
from apps.users.tests.factories import UserFactory

from .factories import FriendshipFactory, InvitationFactory

pytestmark = pytest.mark.django_db

TAB_OF_ZOE = "specific.tab-of-zoe"
TAB_OF_BEN = "specific.tab-of-ben"
TAB_OF_ANNA = "specific.tab-of-anna"


def test_received_invitations_are_the_ones_sent_to_the_user() -> None:
    ada, grace, linus = UserFactory.create_batch(3)
    from_grace = InvitationFactory.create(inviter=grace, invitee=ada)
    InvitationFactory.create(inviter=ada, invitee=linus)

    assert list(received_invitations(ada)) == [from_grace]


def test_sent_invitations_are_the_ones_the_user_sent() -> None:
    ada, grace, linus = UserFactory.create_batch(3)
    to_grace = InvitationFactory.create(inviter=ada, invitee=grace)
    InvitationFactory.create(inviter=linus, invitee=ada)

    assert list(sent_invitations(ada)) == [to_grace]


def test_accepted_invitations_are_no_longer_listed() -> None:
    ada, grace, linus = UserFactory.create_batch(3)
    FriendshipFactory.create(inviter=grace, invitee=ada)
    FriendshipFactory.create(inviter=ada, invitee=linus)

    assert list(received_invitations(ada)) == []
    assert list(sent_invitations(ada)) == []


def test_invitations_are_listed_newest_first() -> None:
    ada = UserFactory.create()
    older = InvitationFactory.create(inviter=ada)
    newer = InvitationFactory.create(inviter=ada)

    assert list(sent_invitations(ada)) == [newer, older]


def test_received_invitations_come_with_their_sender_in_one_query(
    django_assert_num_queries: DjangoAssertNumQueries,
) -> None:
    ada = UserFactory.create()
    InvitationFactory.create_batch(3, invitee=ada)

    with django_assert_num_queries(1):
        [invitation.inviter.full_name for invitation in received_invitations(ada)]


def test_sent_invitations_come_with_the_invited_person_in_one_query(
    django_assert_num_queries: DjangoAssertNumQueries,
) -> None:
    ada = UserFactory.create()
    InvitationFactory.create_batch(3, inviter=ada)

    with django_assert_num_queries(1):
        [invitation.invitee.full_name for invitation in sent_invitations(ada)]


def test_friends_list_shows_online_friends_before_offline_ones() -> None:
    ada = UserFactory.create()
    anna = UserFactory.create(full_name="Anna")
    zoe = UserFactory.create(full_name="Zoe")
    FriendshipFactory.create(inviter=ada, invitee=anna)
    FriendshipFactory.create(inviter=ada, invitee=zoe)
    open_connection(zoe, TAB_OF_ZOE)

    assert list(friends_list(ada)) == [ada, zoe, anna]


def test_friends_list_sorts_online_and_offline_friends_by_name() -> None:
    ada = UserFactory.create()
    ben, zoe, anna, yuri = (
        UserFactory.create(full_name=name) for name in ("Ben", "Zoe", "Anna", "Yuri")
    )
    for friend in (ben, zoe, anna, yuri):
        FriendshipFactory.create(inviter=ada, invitee=friend)
    open_connection(zoe, TAB_OF_ZOE)
    open_connection(ben, TAB_OF_BEN)

    assert list(friends_list(ada)) == [ada, ben, zoe, anna, yuri]


def test_friends_list_puts_the_viewer_before_online_friends_with_earlier_names() -> None:
    ada = UserFactory.create(full_name="Zoe Ada")
    anna = UserFactory.create(full_name="Anna")
    FriendshipFactory.create(inviter=ada, invitee=anna)
    open_connection(anna, TAB_OF_ANNA)

    assert list(friends_list(ada)) == [ada, anna]


def test_friends_list_marks_only_the_viewer_as_you() -> None:
    ada, grace = UserFactory.create_batch(2)
    FriendshipFactory.create(inviter=ada, invitee=grace)

    assert [person.is_you for person in friends_list(ada)] == [True, False]
