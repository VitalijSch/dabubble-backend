import pytest
from asgiref.sync import sync_to_async
from channels.layers import get_channel_layer
from channels.testing import WebsocketCommunicator
from django.contrib.auth.models import AnonymousUser

from apps.core.consumers import CLOSE_CODE_UNAUTHENTICATED
from apps.notifications.consumers import NotificationsConsumer
from apps.notifications.services import (
    DELIVER_TO_BROWSER,
    BrowserEvent,
    group_of,
    group_of_session,
    notify_user,
)
from config.asgi import application

from .browser_tabs import LAPTOP_SESSION, NOTIFICATIONS_PATH, PHONE_SESSION, a_user, connect_as

pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.django_db(transaction=True),
    pytest.mark.usefixtures("close_database_connections_of_consumers"),
]

ALLOWED_ORIGIN = (b"origin", b"http://testserver")
INVITATION_SENT: BrowserEvent = {"type": "friend_invitation.sent", "invitation_id": 3}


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
