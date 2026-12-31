import pytest
from asgiref.sync import sync_to_async
from rest_framework.test import APIClient

from apps.friends.tests.factories import FriendshipFactory
from apps.presence.selectors import is_online
from apps.users.models import User
from apps.users.tests.factories import UserFactory
from apps.users.tests.log_in import (
    ADA_EMAIL,
    browser_with_csrf_cookie,
    log_in,
    log_out,
    login_form,
    session_id_of,
)

from .browser_tabs import a_user, connect_as, wait_until_the_server_closes

pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.django_db(transaction=True),
    pytest.mark.usefixtures("close_database_connections_of_consumers"),
]


async def test_friends_hear_at_once_when_a_user_logs_out() -> None:
    ada, grace = await two_friends()
    graces_tab = await connect_as(grace)
    laptop = await sync_to_async(browser_of_ada)()
    laptop_tab = await connect_as(ada, session_id_of(laptop))
    assert await graces_tab.receive_json_from() == {"type": "friend.online", "friend_id": ada.pk}

    await sync_to_async(log_out)(laptop)
    await wait_until_the_server_closes(laptop_tab)

    assert await graces_tab.receive_json_from() == {"type": "friend.offline", "friend_id": ada.pk}
    await graces_tab.disconnect()


async def test_a_user_stays_online_on_the_devices_they_did_not_log_out() -> None:
    ada, grace = await two_friends()
    graces_tab = await connect_as(grace)
    laptop = await sync_to_async(browser_of_ada)()
    phone = await sync_to_async(browser_of_ada)()
    laptop_tab = await connect_as(ada, session_id_of(laptop))
    phone_tab = await connect_as(ada, session_id_of(phone))
    assert await graces_tab.receive_json_from() == {"type": "friend.online", "friend_id": ada.pk}

    await sync_to_async(log_out)(laptop)
    await wait_until_the_server_closes(laptop_tab)

    assert await sync_to_async(is_online)(ada)
    assert await phone_tab.receive_nothing()
    assert await graces_tab.receive_nothing()
    for tab in (phone_tab, graces_tab):
        await tab.disconnect()


async def two_friends() -> tuple[User, User]:
    ada = await sync_to_async(UserFactory.create)(email=ADA_EMAIL)
    grace = await a_user()
    await sync_to_async(FriendshipFactory.create)(inviter=grace, invitee=ada)
    return ada, grace


def browser_of_ada() -> APIClient:
    browser = browser_with_csrf_cookie()
    log_in(browser, login_form())
    return browser
