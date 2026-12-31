import asyncio

import pytest
from asgiref.sync import sync_to_async
from channels.layers import get_channel_layer
from channels.testing import WebsocketCommunicator
from django.db import OperationalError

from apps.core.consumers import CLOSE_CODE_SERVER_ERROR
from apps.presence import heartbeat
from apps.presence.models import Connection
from apps.presence.selectors import is_online
from apps.presence.tests.stale_tabs import let_time_pass_without_refresh
from apps.users.models import User

from .browser_tabs import a_user, connect_as, wait_until_the_server_closes

pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.django_db(transaction=True),
    pytest.mark.usefixtures("close_database_connections_of_consumers"),
]

SECONDS_FOR_SEVERAL_REFRESHES = 0.2
UNKNOWN_MESSAGE_TYPE = "unknown.message"
DATABASE_IS_DOWN = "the database is down"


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


@pytest.mark.usefixtures("fast_heartbeat")
async def test_a_tab_whose_refresh_fails_is_closed_so_that_the_browser_reconnects(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(heartbeat, "refresh_connection", fail_like_an_unreachable_database)
    browser = await connect_as(await a_user())

    assert await wait_until_the_server_closes(browser) == CLOSE_CODE_SERVER_ERROR
    assert DATABASE_IS_DOWN in caplog.text


def fail_like_an_unreachable_database(_channel_name: str) -> None:
    raise OperationalError(DATABASE_IS_DOWN)


async def only_tab_of(user: User) -> str:
    connection = await Connection.objects.aget(user=user)
    return connection.channel_name


async def crash(browser: WebsocketCommunicator, tab: str) -> None:
    await get_channel_layer().send(tab, {"type": UNKNOWN_MESSAGE_TYPE})
    with pytest.raises(ValueError, match=UNKNOWN_MESSAGE_TYPE):
        await browser.wait()
