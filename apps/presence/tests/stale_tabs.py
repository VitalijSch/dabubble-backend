from datetime import timedelta

from django.utils import timezone

from apps.presence.models import Connection
from apps.presence.selectors import CONNECTION_GOES_STALE_AFTER


def let_time_pass_without_refresh(channel_name: str) -> None:
    long_ago = timezone.now() - CONNECTION_GOES_STALE_AFTER - timedelta(seconds=1)
    Connection.objects.filter(channel_name=channel_name).update(updated_at=long_ago)
