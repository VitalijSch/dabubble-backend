from enum import StrEnum

from apps.friends.selectors import visible_users
from apps.notifications.services import BrowserEvent, notify_user
from apps.users.models import User


class PresenceChange(StrEnum):
    ONLINE = "friend.online"
    OFFLINE = "friend.offline"


def tell_friends(user: User, change: PresenceChange) -> None:
    event: BrowserEvent = {"type": change.value, "friend_id": user.pk}
    for friend_id in visible_users(user).values_list("pk", flat=True):
        notify_user(friend_id, event)
