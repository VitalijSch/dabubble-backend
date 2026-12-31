from asgiref.sync import sync_to_async
from channels.testing import WebsocketCommunicator
from django.contrib.sessions.backends.db import SessionStore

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
    tab = await a_tab_of(user, session_key)
    connected, _ = await tab.connect()
    assert connected
    return tab


async def a_tab_of(user: User, session_key: str) -> WebsocketCommunicator:
    tab = WebsocketCommunicator(NotificationsConsumer.as_asgi(), NOTIFICATIONS_PATH)
    tab.scope["user"] = user
    tab.scope["session"] = await sync_to_async(find_or_create_session)(session_key)
    return tab


def find_or_create_session(session_key: str) -> SessionStore:
    session = SessionStore(session_key)
    if not session.exists(session_key):
        session.save(must_create=True)
    return session


async def wait_until_the_server_closes(tab: WebsocketCommunicator) -> int:
    message = await tab.receive_output()
    assert message["type"] == "websocket.close"
    await tab.disconnect()
    code: int = message["code"]
    return code
