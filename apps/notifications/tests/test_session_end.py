import pytest
from asgiref.sync import sync_to_async
from channels.testing import WebsocketCommunicator

from apps.core.consumers import CLOSE_CODE_UNAUTHENTICATED
from apps.notifications.services import close_tabs_of_session

from .browser_tabs import LAPTOP_SESSION, PHONE_SESSION, a_user, connect_as

pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.django_db(transaction=True),
    pytest.mark.usefixtures("close_database_connections_of_consumers"),
]


async def test_every_tab_of_an_ended_session_is_closed_as_not_logged_in() -> None:
    alice = await a_user()
    tabs = [await connect_as(alice, LAPTOP_SESSION) for _ in range(2)]

    await sync_to_async(close_tabs_of_session)(LAPTOP_SESSION)

    for tab in tabs:
        assert await close_code_of(tab) == CLOSE_CODE_UNAUTHENTICATED
        await tab.disconnect()


async def test_tabs_of_other_sessions_stay_open() -> None:
    phone_tab = await connect_as(await a_user(), PHONE_SESSION)

    await sync_to_async(close_tabs_of_session)(LAPTOP_SESSION)

    assert await phone_tab.receive_nothing()
    await phone_tab.disconnect()


async def close_code_of(tab: WebsocketCommunicator) -> int:
    message = await tab.receive_output()
    assert message["type"] == "websocket.close"
    code: int = message["code"]
    return code
