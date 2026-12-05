from django.db import models

from apps.friends.models import Friendship
from apps.presence.selectors import UserWithOnlineStatus, with_online_status
from apps.users.models import User

NEWEST_FIRST = ("-created_at", "-pk")
ALPHABETICAL = ("full_name", "pk")
ONLINE_FIRST_THEN_ALPHABETICAL = ("-is_online", *ALPHABETICAL)


def friends_list(viewer: User) -> models.QuerySet[UserWithOnlineStatus]:
    friends = with_online_status(visible_users(viewer))
    return friends.order_by(*ONLINE_FIRST_THEN_ALPHABETICAL)


def visible_users(viewer: User) -> models.QuerySet[User]:
    friendships = Friendship.objects.involving(viewer).accepted()
    inviters = models.Q(pk__in=friendships.values("inviter"))
    invitees = models.Q(pk__in=friendships.values("invitee"))
    friends = User.objects.filter(inviters | invitees, is_active=True).exclude(pk=viewer.pk)
    return friends.order_by(*ALPHABETICAL)


def received_invitations(user: User) -> models.QuerySet[Friendship]:
    waiting = Friendship.objects.filter(invitee=user).pending()
    return waiting.select_related("inviter").order_by(*NEWEST_FIRST)


def sent_invitations(user: User) -> models.QuerySet[Friendship]:
    waiting = Friendship.objects.filter(inviter=user).pending()
    return waiting.select_related("invitee").order_by(*NEWEST_FIRST)
