from http import HTTPStatus

import pytest
from rest_framework.test import APIClient

from apps.friends.models import Friendship
from apps.users.tests.factories import UserFactory
from apps.users.tests.profile import logged_in_as

from .factories import InvitationFactory
from .invitations import accept_invitation

pytestmark = pytest.mark.django_db


def test_accepting_answers_with_the_new_friend() -> None:
    ada, grace = UserFactory.create_batch(2)
    invitation = InvitationFactory.create(inviter=grace, invitee=ada)

    answer = accept_invitation(logged_in_as(ada), invitation.pk)

    assert answer.status_code == HTTPStatus.OK, answer.json()
    assert answer.json()["person"]["id"] == grace.pk
    assert answer.json()["accepted_at"] is not None


def test_accepted_invitation_makes_both_friends() -> None:
    ada, grace = UserFactory.create_batch(2)
    invitation = InvitationFactory.create(inviter=grace, invitee=ada)

    accept_invitation(logged_in_as(ada), invitation.pk)

    assert Friendship.objects.between(ada, grace).accepted().exists()


def test_invitation_that_is_not_yours_to_accept_is_not_found() -> None:
    ada, grace = UserFactory.create_batch(2)
    invitation = InvitationFactory.create(inviter=ada, invitee=grace)

    answer = accept_invitation(logged_in_as(ada), invitation.pk)

    assert answer.status_code == HTTPStatus.NOT_FOUND
    assert answer.json()["detail"] == (
        "Diese Einladung gibt es nicht mehr oder sie ist nicht an dich."
    )


def test_visitor_who_is_not_logged_in_cannot_accept() -> None:
    invitation = InvitationFactory.create()

    answer = accept_invitation(APIClient(), invitation.pk)

    assert answer.status_code == HTTPStatus.FORBIDDEN
    assert Friendship.objects.pending().filter(pk=invitation.pk).exists()
