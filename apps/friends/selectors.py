from django.db import models

from apps.friends.models import Friendship
from apps.users.models import User

NEWEST_FIRST = ("-created_at", "-pk")


def received_invitations(user: User) -> models.QuerySet[Friendship]:
    waiting = Friendship.objects.filter(invitee=user).pending()
    return waiting.select_related("inviter").order_by(*NEWEST_FIRST)


def sent_invitations(user: User) -> models.QuerySet[Friendship]:
    waiting = Friendship.objects.filter(inviter=user).pending()
    return waiting.select_related("invitee").order_by(*NEWEST_FIRST)
