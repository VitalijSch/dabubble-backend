import pytest

from apps.presence.models import Connection
from apps.presence.selectors import is_online
from apps.presence.services import close_connection, open_connection, refresh_connection
from apps.users.models import User
from apps.users.tests.factories import UserFactory

from .stale_tabs import let_time_pass_without_refresh

pytestmark = pytest.mark.django_db

FIRST_TAB = "specific.first-tab"
SECOND_TAB = "specific.second-tab"
UNKNOWN_TAB = "specific.unknown-tab"


def test_a_user_without_open_tabs_is_offline() -> None:
    assert not is_online(UserFactory.create())


def test_a_user_with_an_open_tab_is_online() -> None:
    ada = UserFactory.create()

    open_connection(ada, FIRST_TAB)

    assert is_online(ada)


def test_a_user_stays_online_while_another_tab_is_open() -> None:
    ada = UserFactory.create()
    open_connection(ada, FIRST_TAB)
    open_connection(ada, SECOND_TAB)

    close_connection(FIRST_TAB)

    assert is_online(ada)


def test_a_user_goes_offline_when_the_last_tab_closes() -> None:
    ada = UserFactory.create()
    open_connection(ada, FIRST_TAB)

    close_connection(FIRST_TAB)

    assert not is_online(ada)


def test_another_users_tab_does_not_make_a_user_online() -> None:
    ada = UserFactory.create()

    open_connection(UserFactory.create(), FIRST_TAB)

    assert not is_online(ada)


def test_closing_an_unknown_tab_changes_nothing() -> None:
    ada = UserFactory.create()
    open_connection(ada, FIRST_TAB)

    close_connection(UNKNOWN_TAB)

    assert is_online(ada)


def test_a_user_whose_tab_stopped_refreshing_is_offline() -> None:
    ada = UserFactory.create()
    open_connection(ada, FIRST_TAB)

    let_time_pass_without_refresh(FIRST_TAB)

    assert not is_online(ada)


def test_a_refreshed_tab_keeps_the_user_online() -> None:
    ada = UserFactory.create()
    open_connection(ada, FIRST_TAB)
    let_time_pass_without_refresh(FIRST_TAB)

    refresh_connection(FIRST_TAB)

    assert is_online(ada)


def test_a_new_tab_clears_away_the_users_tabs_that_stopped_refreshing() -> None:
    ada = UserFactory.create()
    open_connection(ada, FIRST_TAB)
    let_time_pass_without_refresh(FIRST_TAB)

    open_connection(ada, SECOND_TAB)

    assert tabs_of(ada) == {SECOND_TAB}


def test_a_new_tab_keeps_the_users_other_open_tabs() -> None:
    ada = UserFactory.create()
    open_connection(ada, FIRST_TAB)

    open_connection(ada, SECOND_TAB)

    assert tabs_of(ada) == {FIRST_TAB, SECOND_TAB}


def test_a_new_tab_leaves_the_tabs_of_other_users_alone() -> None:
    grace = UserFactory.create()
    open_connection(grace, FIRST_TAB)
    let_time_pass_without_refresh(FIRST_TAB)

    open_connection(UserFactory.create(), SECOND_TAB)

    assert tabs_of(grace) == {FIRST_TAB}


def tabs_of(user: User) -> set[str]:
    return set(Connection.objects.filter(user=user).values_list("channel_name", flat=True))
