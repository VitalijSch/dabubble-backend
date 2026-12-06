from typing import TYPE_CHECKING

from django.db import models

from apps.friends.models import Friendship
from apps.presence.selectors import OnlineStatus, with_online_status
from apps.users.models import User

if TYPE_CHECKING:
    from django_stubs_ext import WithAnnotations

NEWEST_FIRST = ("-created_at", "-pk")
ALPHABETICAL = ("full_name", "pk")
YOU_FIRST_THEN_ONLINE_THEN_ALPHABETICAL = ("-is_you", "-is_online", *ALPHABETICAL)


class FriendsListEntry(OnlineStatus):
    is_you: bool


type PersonInFriendsList = WithAnnotations[User, FriendsListEntry]


def friends_list(viewer: User) -> models.QuerySet[PersonInFriendsList]:
    viewer_and_friends = User.objects.filter(
        models.Q(pk=viewer.pk) | models.Q(pk__in=visible_users(viewer).values("pk"))
    )
    people = with_online_status(viewer_and_friends).annotate(is_you=is_user(viewer))
    return people.order_by(*YOU_FIRST_THEN_ONLINE_THEN_ALPHABETICAL)


def is_user(user: User) -> models.ExpressionWrapper[models.Q]:
    return models.ExpressionWrapper(models.Q(pk=user.pk), output_field=models.BooleanField())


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
