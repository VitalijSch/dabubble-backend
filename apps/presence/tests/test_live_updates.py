import pytest

from apps.friends.tests.factories import FriendshipFactory, InvitationFactory
from apps.notifications.tests.connections import (
    has_waiting_message,
    next_event_on,
    open_connection_of,
)
from apps.presence.services import close_connection, open_connection
from apps.users.tests.factories import UserFactory

pytestmark = pytest.mark.django_db

FIRST_TAB = "specific.first-tab"
SECOND_TAB = "specific.second-tab"
ONLINE = "friend.online"
OFFLINE = "friend.offline"


def test_friends_hear_when_a_user_opens_their_first_tab() -> None:
    ada, grace = UserFactory.create_batch(2)
    FriendshipFactory.create(inviter=grace, invitee=ada)
    graces_browser = open_connection_of(grace.pk)

    open_connection(ada, FIRST_TAB)

    assert next_event_on(graces_browser) == {"type": ONLINE, "friend_id": ada.pk}


def test_friends_hear_nothing_more_when_a_second_tab_opens() -> None:
    ada, grace = UserFactory.create_batch(2)
    FriendshipFactory.create(inviter=grace, invitee=ada)
    open_connection(ada, FIRST_TAB)
    graces_browser = open_connection_of(grace.pk)

    open_connection(ada, SECOND_TAB)

    assert not has_waiting_message(graces_browser)


def test_people_who_are_not_friends_hear_nothing() -> None:
    ada, invited, stranger = UserFactory.create_batch(3)
    InvitationFactory.create(inviter=ada, invitee=invited)
    browsers = [open_connection_of(person.pk) for person in (invited, stranger)]

    open_connection(ada, FIRST_TAB)

    assert not any(has_waiting_message(browser) for browser in browsers)


def test_friends_hear_when_a_user_closes_their_last_tab() -> None:
    ada, grace = UserFactory.create_batch(2)
    FriendshipFactory.create(inviter=grace, invitee=ada)
    open_connection(ada, FIRST_TAB)
    graces_browser = open_connection_of(grace.pk)

    close_connection(FIRST_TAB)

    assert next_event_on(graces_browser) == {"type": OFFLINE, "friend_id": ada.pk}


def test_friends_hear_nothing_while_another_tab_stays_open() -> None:
    ada, grace = UserFactory.create_batch(2)
    FriendshipFactory.create(inviter=grace, invitee=ada)
    open_connection(ada, FIRST_TAB)
    open_connection(ada, SECOND_TAB)
    graces_browser = open_connection_of(grace.pk)

    close_connection(FIRST_TAB)

    assert not has_waiting_message(graces_browser)
