from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer

from apps.notifications.services import DELIVER_TO_BROWSER, BrowserEvent, group_of, notify_user

ALICE_ID = 7
BOB_ID = 8
INVITATION_SENT: BrowserEvent = {"type": "friend_invitation.sent", "invitation_id": 3}
INVITATION_REMOVED: BrowserEvent = {"type": "friend_invitation.removed", "invitation_id": 4}


def open_connection_of(user_id: int) -> str:
    channel_layer = get_channel_layer()
    connection: str = async_to_sync(channel_layer.new_channel)()
    async_to_sync(channel_layer.group_add)(group_of(user_id), connection)
    return connection


def next_message_on(connection: str) -> object:
    return async_to_sync(get_channel_layer().receive)(connection)


def test_every_open_connection_of_the_user_gets_the_event() -> None:
    first_tab = open_connection_of(ALICE_ID)
    second_tab = open_connection_of(ALICE_ID)

    notify_user(ALICE_ID, INVITATION_SENT)

    expected = {"type": DELIVER_TO_BROWSER, "event": INVITATION_SENT}
    assert next_message_on(first_tab) == expected
    assert next_message_on(second_tab) == expected


def test_other_users_do_not_get_the_event() -> None:
    bobs_tab = open_connection_of(BOB_ID)

    notify_user(ALICE_ID, INVITATION_SENT)
    notify_user(BOB_ID, INVITATION_REMOVED)

    assert next_message_on(bobs_tab) == {"type": DELIVER_TO_BROWSER, "event": INVITATION_REMOVED}
