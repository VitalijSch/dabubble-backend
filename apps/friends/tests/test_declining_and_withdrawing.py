from http import HTTPStatus

import pytest
from rest_framework.test import APIClient

from apps.friends.models import Friendship
from apps.users.tests.factories import UserFactory
from apps.users.tests.profile import logged_in_as

from .factories import InvitationFactory
from .invitations import decline_or_withdraw

pytestmark = pytest.mark.django_db


def test_declining_a_received_invitation_deletes_it() -> None:
    ada = UserFactory.create()
    invitation = InvitationFactory.create(invitee=ada)

    answer = decline_or_withdraw(logged_in_as(ada), invitation.pk)

    assert answer.status_code == HTTPStatus.NO_CONTENT
    assert not Friendship.objects.filter(pk=invitation.pk).exists()


def test_withdrawing_a_sent_invitation_deletes_it() -> None:
    ada = UserFactory.create()
    invitation = InvitationFactory.create(inviter=ada)

    answer = decline_or_withdraw(logged_in_as(ada), invitation.pk)

    assert answer.status_code == HTTPStatus.NO_CONTENT
    assert not Friendship.objects.filter(pk=invitation.pk).exists()


def test_someone_elses_invitation_is_not_found() -> None:
    invitation = InvitationFactory.create()

    answer = decline_or_withdraw(logged_in_as(UserFactory.create()), invitation.pk)

    assert answer.status_code == HTTPStatus.NOT_FOUND
    assert answer.json()["detail"] == (
        "Diese Einladung gibt es nicht mehr oder sie gehört nicht zu dir."
    )


def test_visitor_who_is_not_logged_in_cannot_delete_an_invitation() -> None:
    invitation = InvitationFactory.create()

    answer = decline_or_withdraw(APIClient(), invitation.pk)

    assert answer.status_code == HTTPStatus.FORBIDDEN
    assert Friendship.objects.filter(pk=invitation.pk).exists()
