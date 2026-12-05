from apps.presence.models import Connection
from apps.users.models import User


def open_connection(user: User, channel_name: str) -> None:
    Connection.objects.create(user=user, channel_name=channel_name)


def close_connection(channel_name: str) -> None:
    Connection.objects.filter(channel_name=channel_name).delete()
