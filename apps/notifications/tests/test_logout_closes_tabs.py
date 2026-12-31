import pytest
from asgiref.sync import sync_to_async
from channels.layers import get_channel_layer
from rest_framework.test import APIClient

from apps.core.consumers import CLOSE_CODE_UNAUTHENTICATED
from apps.friends.tests.factories import FriendshipFactory
from apps.notifications.services import group_of_session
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

from .browser_tabs import a_tab_of, a_user, connect_as, wait_until_the_server_closes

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


async def test_a_tab_that_connects_while_the_user_logs_out_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ada = await sync_to_async(UserFactory.create)(email=ADA_EMAIL)
    laptop = await sync_to_async(browser_of_ada)()
    laptop_tab = await a_tab_of(ada, session_id_of(laptop))
    log_out_just_before_the_tab_joins_its_session(monkeypatch, laptop)

    connected, code = await laptop_tab.connect()

    assert not connected
    assert code == CLOSE_CODE_UNAUTHENTICATED
    assert not await sync_to_async(is_online)(ada)
    await laptop_tab.disconnect()


def log_out_just_before_the_tab_joins_its_session(
    monkeypatch: pytest.MonkeyPatch, browser: APIClient
) -> None:
    channel_layer = get_channel_layer()
    join_group = channel_layer.group_add
    group_of_browser = group_of_session(session_id_of(browser))

    async def log_out_then_join(group: str, channel: str) -> None:
        if group == group_of_browser:
            await sync_to_async(log_out)(browser)
        await join_group(group, channel)

    monkeypatch.setattr(channel_layer, "group_add", log_out_then_join)


async def two_friends() -> tuple[User, User]:
    ada = await sync_to_async(UserFactory.create)(email=ADA_EMAIL)
    grace = await a_user()
    await sync_to_async(FriendshipFactory.create)(inviter=grace, invitee=ada)
    return ada, grace


def browser_of_ada() -> APIClient:
    browser = browser_with_csrf_cookie()
    log_in(browser, login_form())
    return browser
