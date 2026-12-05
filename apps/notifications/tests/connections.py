from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer

from apps.notifications.services import group_of

REDIS_IS_DOWN = "Redis is unreachable"
UNREACHABLE_CHANNEL_LAYERS = {
    "default": {"BACKEND": "apps.notifications.tests.connections.UnreachableChannelLayer"}
}


def open_connection_of(user_id: int) -> str:
    channel_layer = get_channel_layer()
    connection: str = async_to_sync(channel_layer.new_channel)()
    async_to_sync(channel_layer.group_add)(group_of(user_id), connection)
    return connection


def next_message_on(connection: str) -> object:
    assert has_waiting_message(connection), "no message arrived on this connection"
    return async_to_sync(get_channel_layer().receive)(connection)


def next_event_on(connection: str) -> object:
    message = next_message_on(connection)
    assert isinstance(message, dict)
    return message["event"]


def has_waiting_message(connection: str) -> bool:
    waiting = get_channel_layer().channels.get(connection)
    return waiting is not None and not waiting.empty()


class UnreachableChannelLayer:
    async def group_send(self, _group: str, _message: object) -> None:
        raise ConnectionError(REDIS_IS_DOWN)
