from http import HTTPStatus
from typing import TYPE_CHECKING

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from rest_framework.test import APIClient

from apps.presence.services import open_connection
from apps.users.tests.factories import UserFactory
from apps.users.tests.profile import logged_in_as

from .factories import FriendshipFactory, InvitationFactory
from .friends_list import friends_of, people_besides_you

if TYPE_CHECKING:
    pass

pytestmark = pytest.mark.django_db

FEW_FRIENDS = 1
MANY_FRIENDS = 5
GRACES_TAB = "specific.graces-tab"


def test_friends_list_shows_name_and_avatar_of_each_friend() -> None:
    ada = UserFactory.create()
    grace = UserFactory.create(full_name="Grace Hopper")
    FriendshipFactory.create(inviter=ada, invitee=grace)

    answer = friends_of(logged_in_as(ada))

    assert answer.status_code == HTTPStatus.OK, answer.json()
    assert people_besides_you(answer) == [
        {
            "id": grace.pk,
            "full_name": "Grace Hopper",
            "avatar": None,
            "default_avatar": "avatar_1",
            "is_online": False,
            "is_you": False,
        }
    ]


def test_friends_list_shows_the_logged_in_user_first_marked_as_you() -> None:
    ada = UserFactory.create(full_name="Zoe Ada")
    FriendshipFactory.create(inviter=ada, invitee=UserFactory.create(full_name="Anna"))

    answer = friends_of(logged_in_as(ada))

    assert answer.json()["results"][0]["id"] == ada.pk
    assert answer.json()["results"][0]["is_you"] is True


def test_logged_in_user_without_friends_sees_only_themselves() -> None:
    ada = UserFactory.create()

    answer = friends_of(logged_in_as(ada))

    assert [person["id"] for person in answer.json()["results"]] == [ada.pk]


def test_friends_list_shows_a_friend_with_an_open_tab_as_online() -> None:
    ada, grace = UserFactory.create_batch(2)
    FriendshipFactory.create(inviter=ada, invitee=grace)
    open_connection(grace, GRACES_TAB)

    answer = friends_of(logged_in_as(ada))

    assert people_besides_you(answer)[0]["is_online"] is True


def test_friends_list_leaves_out_people_whose_invitation_waits() -> None:
    ada = UserFactory.create()
    InvitationFactory.create(inviter=ada)

    answer = friends_of(logged_in_as(ada))

    assert people_besides_you(answer) == []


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
