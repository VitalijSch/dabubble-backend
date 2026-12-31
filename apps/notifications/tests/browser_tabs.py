from asgiref.sync import sync_to_async
from channels.testing import WebsocketCommunicator
from django.conf import settings
from django.contrib.auth import BACKEND_SESSION_KEY, HASH_SESSION_KEY, SESSION_KEY
from django.contrib.sessions.backends.db import SessionStore
from django.contrib.sessions.models import Session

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
    tab.scope["session"] = await sync_to_async(find_or_create_login)(user, session_key)
    return tab


def find_or_create_login(user: User, session_key: str) -> SessionStore:
    if not SessionStore().exists(session_key):
        Session.objects.save(session_key, login_of(user), SessionStore().get_expiry_date())
    return SessionStore(session_key)


def login_of(user: User) -> dict[str, str]:
    return {
        SESSION_KEY: str(user.pk),
        BACKEND_SESSION_KEY: settings.AUTHENTICATION_BACKENDS[0],
        HASH_SESSION_KEY: user.get_session_auth_hash(),
    }


async def wait_until_the_server_closes(tab: WebsocketCommunicator) -> int:
    message = await tab.receive_output()
    assert message["type"] == "websocket.close"
    await tab.disconnect()
    code: int = message["code"]
    return code
