from django.utils import timezone

from apps.presence.live_updates import PresenceChange, tell_friends
from apps.presence.models import Connection
from apps.presence.selectors import is_online, stale_connections_of
from apps.users.models import User


def open_connection(user: User, channel_name: str) -> None:
    stale_connections_of(user).delete()
    is_first_tab = not is_online(user)
    Connection.objects.create(user=user, channel_name=channel_name)
    if is_first_tab:
        tell_friends(user, PresenceChange.ONLINE)


def close_connection(channel_name: str) -> None:
    closing = Connection.objects.select_related("user").filter(channel_name=channel_name).first()
    if closing is None:
        return
    closing.delete()
    if not is_online(closing.user):
        tell_friends(closing.user, PresenceChange.OFFLINE)


def refresh_connection(channel_name: str) -> None:
    Connection.objects.filter(channel_name=channel_name).update(updated_at=timezone.now())
