from apps.notifications.services import (
    DELIVER_TO_BROWSER,
    BrowserEvent,
    group_of_session,
    notify_user,
)

from .connections import next_message_on, open_connection_of

ALICE_ID = 7
BOB_ID = 8
SESSION_KEY = "a-secret-session-key"
INVITATION_SENT: BrowserEvent = {"type": "friend_invitation.sent", "invitation_id": 3}
INVITATION_REMOVED: BrowserEvent = {"type": "friend_invitation.removed", "invitation_id": 4}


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


def test_the_group_of_a_session_does_not_reveal_its_key() -> None:
    assert SESSION_KEY not in group_of_session(SESSION_KEY)
