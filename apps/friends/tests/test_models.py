import pytest
from django.db import IntegrityError

from apps.friends.models import Friendship
from apps.users.tests.factories import UserFactory

from .factories import InvitationFactory

pytestmark = pytest.mark.django_db


def test_new_invitation_is_not_accepted_yet() -> None:
    invitation = InvitationFactory.create()

    assert invitation.accepted_at is None


def test_user_cannot_invite_themselves() -> None:
    ada = UserFactory.create()

    with pytest.raises(IntegrityError):
        InvitationFactory.create(inviter=ada, invitee=ada)


def test_user_cannot_invite_the_same_person_twice() -> None:
    ada, grace = UserFactory.create_batch(2)
    InvitationFactory.create(inviter=ada, invitee=grace)

    with pytest.raises(IntegrityError):
        InvitationFactory.create(inviter=ada, invitee=grace)


def test_two_people_cannot_invite_each_other() -> None:
    ada, grace = UserFactory.create_batch(2)
    InvitationFactory.create(inviter=ada, invitee=grace)

    with pytest.raises(IntegrityError):
        InvitationFactory.create(inviter=grace, invitee=ada)


def test_deleting_a_user_deletes_their_friendships() -> None:
    invitation = InvitationFactory.create()

    invitation.invitee.delete()

    assert not Friendship.objects.exists()


def test_friendship_is_shown_as_inviter_and_invitee() -> None:
    ada = UserFactory.build(email="ada@example.com")
    grace = UserFactory.build(email="grace@example.com")

    invitation = InvitationFactory.build(inviter=ada, invitee=grace)

    assert str(invitation) == "ada@example.com → grace@example.com"
