from http import HTTPStatus
from typing import TYPE_CHECKING

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from rest_framework.test import APIClient

from apps.presence.services import open_connection
from apps.users.tests.factories import UserFactory
from apps.users.tests.profile import logged_in_as

from .factories import FriendshipFactory, InvitationFactory

if TYPE_CHECKING:
    from rest_framework.response import _MonkeyPatchedResponse as ApiAnswer

pytestmark = pytest.mark.django_db

FEW_FRIENDS = 1
MANY_FRIENDS = 5
GRACES_TAB = "specific.graces-tab"


def friends_of(browser: APIClient) -> ApiAnswer:
    return browser.get(reverse("friends:friends"))


def test_friends_list_shows_name_and_avatar_of_each_friend() -> None:
    ada = UserFactory.create()
    grace = UserFactory.create(full_name="Grace Hopper")
    FriendshipFactory.create(inviter=ada, invitee=grace)

    answer = friends_of(logged_in_as(ada))

    assert answer.status_code == HTTPStatus.OK, answer.json()
    assert answer.json()["results"] == [
        {
            "id": grace.pk,
            "full_name": "Grace Hopper",
            "avatar": None,
            "default_avatar": "avatar_1",
            "is_online": False,
        }
    ]


def test_friends_list_shows_a_friend_with_an_open_tab_as_online() -> None:
    ada, grace = UserFactory.create_batch(2)
    FriendshipFactory.create(inviter=ada, invitee=grace)
    open_connection(grace, GRACES_TAB)

    answer = friends_of(logged_in_as(ada))

    assert answer.json()["results"][0]["is_online"] is True


def test_friends_list_leaves_out_people_whose_invitation_waits() -> None:
    ada = UserFactory.create()
    InvitationFactory.create(inviter=ada)

    answer = friends_of(logged_in_as(ada))

    assert answer.json()["results"] == []


def test_visitor_who_is_not_logged_in_sees_no_friends() -> None:
    assert friends_of(APIClient()).status_code == HTTPStatus.FORBIDDEN


def test_friends_list_costs_the_same_queries_however_many_friends_there_are() -> None:
    assert queries_to_list_friends(FEW_FRIENDS) == queries_to_list_friends(MANY_FRIENDS)


def queries_to_list_friends(friend_count: int) -> int:
    ada = UserFactory.create()
    FriendshipFactory.create_batch(friend_count, inviter=ada)
    browser = logged_in_as(ada)
    with CaptureQueriesContext(connection) as queries:
        friends_of(browser)
    return len(queries)
