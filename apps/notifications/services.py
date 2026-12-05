from collections.abc import Mapping

from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer

DELIVER_TO_BROWSER = "deliver.event"

type BrowserEvent = Mapping[str, str | int]


def notify_user(user_id: int, event: BrowserEvent) -> None:
    message = {"type": DELIVER_TO_BROWSER, "event": dict(event)}
    async_to_sync(get_channel_layer().group_send)(group_of(user_id), message)


def group_of(user_id: int) -> str:
    return f"user_{user_id}"
