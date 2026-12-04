from typing import ClassVar, Self

from django.conf import settings
from django.db import models
from django.db.models.functions import Greatest, Least

from apps.core.models import TimeStampedModel
from apps.users.models import User

NOT_WITH_YOURSELF = "A user cannot be friends with themselves."
ONE_FRIENDSHIP_PER_PAIR = "These two users already have a friendship or an invitation."


class FriendshipQuerySet(models.QuerySet["Friendship"]):
    def between(self, one: User, other: User) -> Self:
        return self.filter(
            models.Q(inviter=one, invitee=other) | models.Q(inviter=other, invitee=one)
        )

    def involving(self, user: User) -> Self:
        return self.filter(models.Q(inviter=user) | models.Q(invitee=user))

    def accepted(self) -> Self:
        return self.filter(accepted_at__isnull=False)

    def pending(self) -> Self:
        return self.filter(accepted_at__isnull=True)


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

    objects = FriendshipQuerySet.as_manager()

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
