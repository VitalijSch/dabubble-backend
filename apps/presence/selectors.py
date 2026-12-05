from datetime import timedelta
from typing import TYPE_CHECKING, TypedDict

from django.db import models
from django.utils import timezone

from apps.presence.models import Connection
from apps.users.models import User

if TYPE_CHECKING:
    from django_stubs_ext import WithAnnotations

CONNECTION_GOES_STALE_AFTER = timedelta(seconds=90)


class OnlineStatus(TypedDict):
    is_online: bool


type UserWithOnlineStatus = WithAnnotations[User, OnlineStatus]


def is_online(user: User) -> bool:
    return open_connections_of(user).exists()


def with_online_status(users: models.QuerySet[User]) -> models.QuerySet[UserWithOnlineStatus]:
    return users.annotate(is_online=models.Exists(open_connections_of(models.OuterRef("pk"))))


def open_connections_of(user: User | models.OuterRef) -> models.QuerySet[Connection]:
    fresh_since = timezone.now() - CONNECTION_GOES_STALE_AFTER
    return Connection.objects.filter(user=user, updated_at__gte=fresh_since)
