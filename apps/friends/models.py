from typing import ClassVar

from django.conf import settings
from django.db import models
from django.db.models.functions import Greatest, Least

from apps.core.models import TimeStampedModel

NOT_WITH_YOURSELF = "A user cannot be friends with themselves."
ONE_FRIENDSHIP_PER_PAIR = "These two users already have a friendship or an invitation."


class Friendship(TimeStampedModel):
    inviter = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="friendships_as_inviter",
    )
    invitee = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="friendships_as_invitee",
    )
    accepted_at = models.DateTimeField(
        "accepted at",
        null=True,
        blank=True,
        help_text="When the invitee accepted, empty while the invitation is pending.",
    )

    class Meta:
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.CheckConstraint(
                condition=~models.Q(inviter=models.F("invitee")),
                name="friends_friendship_not_with_yourself",
                violation_error_message=NOT_WITH_YOURSELF,
            ),
            models.UniqueConstraint(
                Least("inviter", "invitee"),
                Greatest("inviter", "invitee"),
                name="friends_friendship_one_per_pair",
                violation_error_message=ONE_FRIENDSHIP_PER_PAIR,
            ),
        ]

    def __str__(self) -> str:
        return f"{self.inviter} → {self.invitee}"
