from channels.layers import BaseChannelLayer
from django.conf import settings
from django.db import models

from apps.core.models import TimeStampedModel


class Connection(TimeStampedModel):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="connections",
    )
    channel_name = models.CharField(
        "channel name",
        max_length=BaseChannelLayer.MAX_NAME_LENGTH,
        unique=True,
        help_text="The Channels name of one open WebSocket, one per browser tab.",
    )

    def __str__(self) -> str:
        return f"{self.user} on {self.channel_name}"
