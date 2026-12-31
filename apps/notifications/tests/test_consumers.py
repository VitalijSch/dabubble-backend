import asyncio
from collections.abc import AsyncIterator
from datetime import timedelta

import pytest
import pytest_asyncio
from asgiref.sync import sync_to_async
from channels.layers import get_channel_layer
from channels.testing import WebsocketCommunicator
from django.contrib.auth.models import AnonymousUser
from django.contrib.sessions.backends.base import SessionBase
from django.db import connections

from apps.core.consumers import CLOSE_CODE_UNAUTHENTICATED
from apps.notifications.consumers import NotificationsConsumer
from apps.notifications.services import (
    DELIVER_TO_BROWSER,
    BrowserEvent,
    group_of,
    group_of_session,
    notify_user,
)
from apps.presence import heartbeat, selectors
from apps.presence.models import Connection
from apps.presence.selectors import is_online
from apps.presence.tests.stale_tabs import let_time_pass_without_refresh
from apps.users.models import User
from apps.users.tests.factories import UserFactory
from config.asgi import application

pytestmark = [pytest.mark.asyncio, pytest.mark.django_db(transaction=True)]

NOTIFICATIONS_PATH = "/ws/notifications/"
ALLOWED_ORIGIN = (b"origin", b"http://testserver")
INVITATION_SENT: BrowserEvent = {"type": "friend_invitation.sent", "invitation_id": 3}
FAST_REFRESH_INTERVAL = timedelta(milliseconds=10)
SECONDS_FOR_SEVERAL_REFRESHES = 0.2
UNKNOWN_MESSAGE_TYPE = "unknown.message"
LAPTOP_SESSION = "session-on-the-laptop"
PHONE_SESSION = "session-on-the-phone"


@pytest_asyncio.fixture(autouse=True)
async def close_database_connections_of_consumers() -> AsyncIterator[None]:
    yield
    await sync_to_async(connections.close_all)()


async def a_user() -> User:
    user: User = await sync_to_async(UserFactory.create)()
    return user


async def connect_as(user: User, session_key: str = LAPTOP_SESSION) -> WebsocketCommunicator:
    communicator = WebsocketCommunicator(NotificationsConsumer.as_asgi(), NOTIFICATIONS_PATH)
    communicator.scope["user"] = user
    communicator.scope["session"] = SessionBase(session_key)
    connected, _ = await communicator.connect()
    assert connected
    return communicator


async def test_logged_in_user_gets_the_events_sent_to_them() -> None:
    alice = await a_user()
    browser = await connect_as(alice)

    await sync_to_async(notify_user)(alice.pk, INVITATION_SENT)

    assert await browser.receive_json_from() == INVITATION_SENT
    await browser.disconnect()


async def test_events_for_someone_else_do_not_arrive() -> None:
    browser = await connect_as(await a_user())

    await sync_to_async(notify_user)((await a_user()).pk, INVITATION_SENT)

    assert await browser.receive_nothing()
    await browser.disconnect()


async def test_a_session_reaches_all_its_tabs_but_no_other_device() -> None:
    alice = await a_user()
    first_laptop_tab = await connect_as(alice, LAPTOP_SESSION)
    second_laptop_tab = await connect_as(alice, LAPTOP_SESSION)
    phone_tab = await connect_as(alice, PHONE_SESSION)

    await get_channel_layer().group_send(
        group_of_session(LAPTOP_SESSION), {"type": DELIVER_TO_BROWSER, "event": INVITATION_SENT}
    )

    assert await first_laptop_tab.receive_json_from() == INVITATION_SENT
    assert await second_laptop_tab.receive_json_from() == INVITATION_SENT
    assert await phone_tab.receive_nothing()
    for tab in (first_laptop_tab, second_laptop_tab, phone_tab):
        await tab.disconnect()


async def test_closed_connection_leaves_the_users_group() -> None:
    dave = await a_user()
    browser = await connect_as(dave)

    await browser.disconnect()

    assert not get_channel_layer().groups.get(group_of(dave.pk))


async def test_a_user_is_online_while_connected() -> None:
    alice = await a_user()

    browser = await connect_as(alice)

    assert await sync_to_async(is_online)(alice)
    await browser.disconnect()


async def test_a_user_is_offline_after_disconnecting() -> None:
    alice = await a_user()
    browser = await connect_as(alice)

    await browser.disconnect()

    assert not await sync_to_async(is_online)(alice)


async def test_a_user_is_offline_after_their_connection_crashed() -> None:
    alice = await a_user()
    browser = await connect_as(alice)

    await crash(browser, await only_tab_of(alice))

    assert not await sync_to_async(is_online)(alice)


@pytest.mark.usefixtures("fast_heartbeat")
async def test_an_open_tab_keeps_its_user_online() -> None:
    alice = await a_user()
    browser = await connect_as(alice)
    await sync_to_async(let_time_pass_without_refresh)(await only_tab_of(alice))

    await asyncio.sleep(SECONDS_FOR_SEVERAL_REFRESHES)

    assert await sync_to_async(is_online)(alice)
    await browser.disconnect()


@pytest.mark.usefixtures("fast_heartbeat")
async def test_a_closed_tab_stops_refreshing(monkeypatch: pytest.MonkeyPatch) -> None:
    refreshed_tabs: list[str] = []
    monkeypatch.setattr(heartbeat, "refresh_connection", refreshed_tabs.append)
    browser = await connect_as(await a_user())
    await browser.disconnect()
    refreshes_before_closing = len(refreshed_tabs)

    await asyncio.sleep(SECONDS_FOR_SEVERAL_REFRESHES)

    assert len(refreshed_tabs) == refreshes_before_closing


@pytest.mark.usefixtures("fast_heartbeat")
async def test_a_crashed_tab_stops_refreshing(monkeypatch: pytest.MonkeyPatch) -> None:
    refreshed_tabs: list[str] = []
    monkeypatch.setattr(heartbeat, "refresh_connection", refreshed_tabs.append)
    alice = await a_user()
    browser = await connect_as(alice)
    await crash(browser, await only_tab_of(alice))
    refreshes_before_crashing = len(refreshed_tabs)

    await asyncio.sleep(SECONDS_FOR_SEVERAL_REFRESHES)

    assert len(refreshed_tabs) == refreshes_before_crashing


@pytest.fixture
def fast_heartbeat(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(selectors, "REFRESH_INTERVAL", FAST_REFRESH_INTERVAL)


async def only_tab_of(user: User) -> str:
    connection = await Connection.objects.aget(user=user)
    return connection.channel_name


async def crash(browser: WebsocketCommunicator, tab: str) -> None:
    await get_channel_layer().send(tab, {"type": UNKNOWN_MESSAGE_TYPE})
    with pytest.raises(ValueError, match=UNKNOWN_MESSAGE_TYPE):
        await browser.wait()


async def test_anonymous_user_is_rejected() -> None:
    communicator = WebsocketCommunicator(NotificationsConsumer.as_asgi(), NOTIFICATIONS_PATH)
    communicator.scope["user"] = AnonymousUser()

    connected, code = await communicator.connect()

    assert not connected
    assert code == CLOSE_CODE_UNAUTHENTICATED
    await communicator.disconnect()


async def test_notifications_are_served_at_ws_notifications() -> None:
    communicator = WebsocketCommunicator(application, NOTIFICATIONS_PATH, headers=[ALLOWED_ORIGIN])

    connected, code = await communicator.connect()

    assert not connected
    assert code == CLOSE_CODE_UNAUTHENTICATED
    await communicator.disconnect()
