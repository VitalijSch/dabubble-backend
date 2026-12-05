import logging

import pytest
from pytest_django.fixtures import Settings

from apps.friends.models import Friendship
from apps.friends.services import send_or_accept_invitation, unfriend
from apps.notifications.tests.connections import REDIS_IS_DOWN, UNREACHABLE_CHANNEL_LAYERS

from .factories import FriendshipFactory
from .invitations import GRACE_EMAIL
from .live_updates import CommitCatcher, ada_and_grace

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def redis_is_down(settings: Settings) -> None:
    settings.CHANNEL_LAYERS = UNREACHABLE_CHANNEL_LAYERS


def test_an_invitation_is_sent_even_when_live_updates_cannot_be_delivered(
    django_capture_on_commit_callbacks: CommitCatcher,
) -> None:
    ada, _grace = ada_and_grace()

    with django_capture_on_commit_callbacks(execute=True):
        invitation = send_or_accept_invitation(ada, GRACE_EMAIL)

    assert Friendship.objects.filter(pk=invitation.pk).exists()


def test_unfriending_works_even_when_live_updates_cannot_be_delivered(
    django_capture_on_commit_callbacks: CommitCatcher,
) -> None:
    ada, grace = ada_and_grace()
    FriendshipFactory.create(inviter=ada, invitee=grace)

    with django_capture_on_commit_callbacks(execute=True):
        unfriend(ada, grace.pk)

    assert not Friendship.objects.between(ada, grace).exists()


def test_an_undelivered_live_update_is_logged_as_an_error(
    django_capture_on_commit_callbacks: CommitCatcher,
    caplog: pytest.LogCaptureFixture,
) -> None:
    ada, _grace = ada_and_grace()

    with caplog.at_level(logging.ERROR), django_capture_on_commit_callbacks(execute=True):
        send_or_accept_invitation(ada, GRACE_EMAIL)

    assert REDIS_IS_DOWN in caplog.text
