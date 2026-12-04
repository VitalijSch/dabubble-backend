from collections.abc import Callable
from http import HTTPStatus
from typing import TYPE_CHECKING

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from rest_framework.test import APIClient

from apps.users.models import User
from apps.users.tests.factories import UserFactory
from apps.users.tests.profile import logged_in_as

from .factories import InvitationFactory
from .invitations import people_in, received_invitations_of, sent_invitations_of

if TYPE_CHECKING:
    from rest_framework.response import _MonkeyPatchedResponse as ApiAnswer

pytestmark = pytest.mark.django_db

FEW_INVITATIONS = 1
MANY_INVITATIONS = 5


def test_received_invitations_show_who_sent_them() -> None:
    ada, grace = UserFactory.create_batch(2)
    InvitationFactory.create(inviter=grace, invitee=ada)

    answer = received_invitations_of(logged_in_as(ada))

    assert answer.status_code == HTTPStatus.OK, answer.json()
    assert people_in(answer) == [grace.pk]


def test_sent_invitations_show_who_was_invited() -> None:
    ada, grace = UserFactory.create_batch(2)
    InvitationFactory.create(inviter=ada, invitee=grace)

    answer = sent_invitations_of(logged_in_as(ada))

    assert answer.status_code == HTTPStatus.OK, answer.json()
    assert people_in(answer) == [grace.pk]


@pytest.mark.parametrize("list_of", [received_invitations_of, sent_invitations_of])
def test_visitor_who_is_not_logged_in_sees_no_invitations(
    list_of: Callable[[APIClient], ApiAnswer],
) -> None:
    assert list_of(APIClient()).status_code == HTTPStatus.FORBIDDEN


def test_received_invitations_cost_the_same_queries_however_many_there_are() -> None:
    assert queries_to_list(received_invitations_of, FEW_INVITATIONS) == queries_to_list(
        received_invitations_of, MANY_INVITATIONS
    )


def test_sent_invitations_cost_the_same_queries_however_many_there_are() -> None:
    assert queries_to_list(sent_invitations_of, FEW_INVITATIONS) == queries_to_list(
        sent_invitations_of, MANY_INVITATIONS
    )


def queries_to_list(list_of: Callable[[APIClient], ApiAnswer], invitation_count: int) -> int:
    ada = UserFactory.create()
    invite_each_other(ada, invitation_count)
    browser = logged_in_as(ada)
    with CaptureQueriesContext(connection) as queries:
        list_of(browser)
    return len(queries)


def invite_each_other(user: User, invitation_count: int) -> None:
    InvitationFactory.create_batch(invitation_count, invitee=user)
    InvitationFactory.create_batch(invitation_count, inviter=user)
