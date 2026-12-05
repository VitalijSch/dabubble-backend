import pytest
from asgiref.sync import sync_to_async
from channels.layers import get_channel_layer
from channels.testing import WebsocketCommunicator
from django.contrib.auth.models import AnonymousUser

from apps.core.consumers import CLOSE_CODE_UNAUTHENTICATED
from apps.notifications.consumers import NotificationsConsumer
from apps.notifications.services import BrowserEvent, group_of, notify_user
from apps.users.models import User
from config.asgi import application

pytestmark = pytest.mark.asyncio

NOTIFICATIONS_PATH = "/ws/notifications/"
ALLOWED_ORIGIN = (b"origin", b"http://testserver")
ALICE_ID = 21
BOB_ID = 22
CAROL_ID = 23
DAVE_ID = 24
INVITATION_SENT: BrowserEvent = {"type": "friend_invitation.sent", "invitation_id": 3}


async def connect_as(user_id: int) -> WebsocketCommunicator:
    communicator = WebsocketCommunicator(NotificationsConsumer.as_asgi(), NOTIFICATIONS_PATH)
    communicator.scope["user"] = User(pk=user_id, email=f"user{user_id}@example.com")
    connected, _ = await communicator.connect()
    assert connected
    return communicator


async def test_logged_in_user_gets_the_events_sent_to_them() -> None:
    browser = await connect_as(ALICE_ID)

    await sync_to_async(notify_user)(ALICE_ID, INVITATION_SENT)

    assert await browser.receive_json_from() == INVITATION_SENT
    await browser.disconnect()


async def test_events_for_someone_else_do_not_arrive() -> None:
    browser = await connect_as(BOB_ID)

    await sync_to_async(notify_user)(CAROL_ID, INVITATION_SENT)

    assert await browser.receive_nothing()
    await browser.disconnect()


async def test_closed_connection_leaves_the_users_group() -> None:
    browser = await connect_as(DAVE_ID)

    await browser.disconnect()

    assert not get_channel_layer().groups.get(group_of(DAVE_ID))


async def test_anonymous_user_is_rejected() -> None:
    communicator = WebsocketCommunicator(NotificationsConsumer.as_asgi(), NOTIFICATIONS_PATH)
    communicator.scope["user"] = AnonymousUser()

    connected, code = await communicator.connect()

    assert not connected
    assert code == CLOSE_CODE_UNAUTHENTICATED


async def test_notifications_are_served_at_ws_notifications() -> None:
    communicator = WebsocketCommunicator(application, NOTIFICATIONS_PATH, headers=[ALLOWED_ORIGIN])

    connected, code = await communicator.connect()

    assert not connected
    assert code == CLOSE_CODE_UNAUTHENTICATED
