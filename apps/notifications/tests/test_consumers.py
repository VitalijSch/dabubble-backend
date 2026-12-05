from collections.abc import AsyncIterator

import pytest
import pytest_asyncio
from asgiref.sync import sync_to_async
from channels.layers import get_channel_layer
from channels.testing import WebsocketCommunicator
from django.contrib.auth.models import AnonymousUser
from django.db import connections

from apps.core.consumers import CLOSE_CODE_UNAUTHENTICATED
from apps.notifications.consumers import NotificationsConsumer
from apps.notifications.services import BrowserEvent, group_of, notify_user
from apps.presence.selectors import is_online
from apps.users.models import User
from apps.users.tests.factories import UserFactory
from config.asgi import application

pytestmark = [pytest.mark.asyncio, pytest.mark.django_db(transaction=True)]

NOTIFICATIONS_PATH = "/ws/notifications/"
ALLOWED_ORIGIN = (b"origin", b"http://testserver")
INVITATION_SENT: BrowserEvent = {"type": "friend_invitation.sent", "invitation_id": 3}


@pytest_asyncio.fixture(autouse=True)
async def close_database_connections_of_consumers() -> AsyncIterator[None]:
    yield
    await sync_to_async(connections.close_all)()


async def a_user() -> User:
    user: User = await sync_to_async(UserFactory.create)()
    return user


async def connect_as(user: User) -> WebsocketCommunicator:
    communicator = WebsocketCommunicator(NotificationsConsumer.as_asgi(), NOTIFICATIONS_PATH)
    communicator.scope["user"] = user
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
