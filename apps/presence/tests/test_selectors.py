import pytest
from pytest_django import DjangoAssertNumQueries

from apps.presence.selectors import with_online_status
from apps.presence.services import open_connection
from apps.users.models import User
from apps.users.tests.factories import UserFactory

pytestmark = pytest.mark.django_db

ADAS_TAB = "specific.adas-tab"


def test_online_status_tells_who_has_an_open_tab() -> None:
    ada, grace = UserFactory.create_batch(2)
    open_connection(ada, ADAS_TAB)

    users = with_online_status(User.objects.filter(pk__in=[ada.pk, grace.pk]))

    assert {user.pk: user.is_online for user in users} == {ada.pk: True, grace.pk: False}


def test_online_status_of_many_users_costs_one_query(
    django_assert_num_queries: DjangoAssertNumQueries,
) -> None:
    UserFactory.create_batch(3)

    with django_assert_num_queries(1):
        list(with_online_status(User.objects.all()))
