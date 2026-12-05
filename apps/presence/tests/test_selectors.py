import pytest
from pytest_django import DjangoAssertNumQueries

from apps.presence.selectors import with_online_status
from apps.presence.services import open_connection
from apps.users.models import User
from apps.users.tests.factories import UserFactory

from .stale_tabs import let_time_pass_without_refresh

pytestmark = pytest.mark.django_db

ADAS_TAB = "specific.adas-tab"


def test_online_status_tells_who_has_an_open_tab() -> None:
    ada, grace = UserFactory.create_batch(2)
    open_connection(ada, ADAS_TAB)

    users = with_online_status(User.objects.filter(pk__in=[ada.pk, grace.pk]))

    assert {user.pk: user.is_online for user in users} == {ada.pk: True, grace.pk: False}


def test_online_status_ignores_a_tab_that_stopped_refreshing() -> None:
    ada = UserFactory.create()
    open_connection(ada, ADAS_TAB)
    let_time_pass_without_refresh(ADAS_TAB)

    [user] = with_online_status(User.objects.filter(pk=ada.pk))

    assert not user.is_online


def test_online_status_of_many_users_costs_one_query(
    django_assert_num_queries: DjangoAssertNumQueries,
) -> None:
    UserFactory.create_batch(3)

    with django_assert_num_queries(1):
        list(with_online_status(User.objects.all()))
