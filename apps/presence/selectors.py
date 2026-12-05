from apps.presence.models import Connection
from apps.users.models import User


def is_online(user: User) -> bool:
    return Connection.objects.filter(user=user).exists()
