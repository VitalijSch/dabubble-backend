from http import HTTPStatus
from typing import TYPE_CHECKING

import pytest
from django.urls import reverse
from rest_framework.test import APIClient

from apps.friends.models import Friendship
from apps.users.tests.factories import UserFactory
from apps.users.tests.profile import logged_in_as

from .factories import FriendshipFactory

if TYPE_CHECKING:
    from rest_framework.response import _MonkeyPatchedResponse as ApiAnswer

pytestmark = pytest.mark.django_db


def unfriend(browser: APIClient, user_id: int) -> ApiAnswer:
    return browser.delete(reverse("friends:friend", kwargs={"user_id": user_id}))


def test_unfriending_ends_the_friendship() -> None:
    ada, grace = UserFactory.create_batch(2)
    FriendshipFactory.create(inviter=grace, invitee=ada)

    answer = unfriend(logged_in_as(ada), grace.pk)

    assert answer.status_code == HTTPStatus.NO_CONTENT
    assert not Friendship.objects.between(ada, grace).exists()


def test_stranger_is_not_found() -> None:
    answer = unfriend(logged_in_as(UserFactory.create()), UserFactory.create().pk)

    assert answer.status_code == HTTPStatus.NOT_FOUND
    assert answer.json()["detail"] == "Diese Person ist nicht in deiner Freundesliste."


def test_visitor_who_is_not_logged_in_cannot_unfriend() -> None:
    friendship = FriendshipFactory.create()

    answer = unfriend(APIClient(), friendship.invitee.pk)

    assert answer.status_code == HTTPStatus.FORBIDDEN
    assert Friendship.objects.filter(pk=friendship.pk).exists()
