from enum import StrEnum

from django.db import transaction

from apps.friends.models import Friendship
from apps.notifications.services import BrowserEvent, notify_user


class InvitationChange(StrEnum):
    SENT = "friend_invitation.sent"
    ACCEPTED = "friend_invitation.accepted"
    REMOVED = "friend_invitation.removed"


def tell_both_after_commit(invitation: Friendship, change: InvitationChange) -> None:
    event: BrowserEvent = {"type": change.value, "invitation_id": invitation.pk}
    both = (invitation.inviter_id, invitation.invitee_id)
    transaction.on_commit(lambda: tell_each(both, event))


def tell_each(user_ids: tuple[int, int], event: BrowserEvent) -> None:
    for user_id in user_ids:
        notify_user(user_id, event)
