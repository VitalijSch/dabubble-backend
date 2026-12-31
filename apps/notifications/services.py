from collections.abc import Mapping

from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer
from django.utils.crypto import salted_hmac

DELIVER_TO_BROWSER = "deliver.event"
CLOSE_TAB = "close.tab"
SESSION_HASH_SALT = "apps.notifications.session_group"

type BrowserEvent = Mapping[str, str | int]


def notify_user(user_id: int, event: BrowserEvent) -> None:
    message = {"type": DELIVER_TO_BROWSER, "event": dict(event)}
    async_to_sync(get_channel_layer().group_send)(group_of(user_id), message)


def close_tabs_of_session(session_key: str) -> None:
    async_to_sync(get_channel_layer().group_send)(
        group_of_session(session_key), {"type": CLOSE_TAB}
    )


def group_of(user_id: int) -> str:
    return f"user_{user_id}"


def group_of_session(session_key: str) -> str:
    session_hash = salted_hmac(SESSION_HASH_SALT, session_key, algorithm="sha256").hexdigest()
    return f"session_{session_hash}"
