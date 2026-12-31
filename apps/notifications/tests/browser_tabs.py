from asgiref.sync import sync_to_async
from channels.testing import WebsocketCommunicator
from django.contrib.sessions.backends.base import SessionBase

from apps.notifications.consumers import NotificationsConsumer
from apps.users.models import User
from apps.users.tests.factories import UserFactory

NOTIFICATIONS_PATH = "/ws/notifications/"
LAPTOP_SESSION = "session-on-the-laptop"
PHONE_SESSION = "session-on-the-phone"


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


async def wait_until_the_server_closes(tab: WebsocketCommunicator) -> int:
    message = await tab.receive_output()
    assert message["type"] == "websocket.close"
    await tab.disconnect()
    code: int = message["code"]
    return code
