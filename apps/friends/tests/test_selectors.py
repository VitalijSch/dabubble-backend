import pytest
from pytest_django import DjangoAssertNumQueries

from apps.friends.selectors import received_invitations, sent_invitations
from apps.users.tests.factories import UserFactory

from .factories import FriendshipFactory, InvitationFactory

pytestmark = pytest.mark.django_db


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
