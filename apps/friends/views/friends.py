from django.db import models
from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework import exceptions, generics, status
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.core.openapi import (
    NOT_LOGGED_IN,
    NOT_LOGGED_IN_OR_CSRF_CHECK_FAILED,
    ErrorDetailSerializer,
)
from apps.friends import selectors, services
from apps.friends.serializers import FriendSerializer
from apps.users.models import User
from apps.users.views.me import logged_in_user

NOT_YOUR_FRIEND = "Diese Person ist nicht in deiner Freundesliste."


@extend_schema(
    description=(
        "The logged-in user themselves, marked with `is_you`, followed by their friends: "
        "everyone who accepted an invitation from them or whose invitation they accepted. Only "
        "these users are visible to them. Online friends come first, then offline ones, each "
        "group sorted by name."
    ),
    responses={200: FriendSerializer(many=True), 403: NOT_LOGGED_IN},
)
class FriendsView(generics.ListAPIView[User]):
    serializer_class = FriendSerializer

    def get_queryset(self) -> models.QuerySet[selectors.PersonInFriendsList]:
        return selectors.friends_list(logged_in_user(self.request))


class FriendView(APIView):
    @extend_schema(
        description=(
            "End the friendship with this user. Both stop seeing each other at once, and either "
            "can invite the other again later.\n"
            "\n"
            "Needs the `X-CSRFToken` header (see `auth/csrf/`)."
        ),
        responses={
            204: OpenApiResponse(description="Unfriended."),
            403: NOT_LOGGED_IN_OR_CSRF_CHECK_FAILED,
            404: OpenApiResponse(
                response=ErrorDetailSerializer,
                description="No friend with this user ID: a stranger, a waiting invitation, or "
                "no such user. The answer is the same so it tells nothing about other users.",
            ),
        },
    )
    def delete(self, request: Request, user_id: int) -> Response:
        unfriend_or_explain(logged_in_user(request), user_id)
        return Response(status=status.HTTP_204_NO_CONTENT)


def unfriend_or_explain(user: User, friend_id: int) -> None:
    try:
        services.unfriend(user, friend_id)
    except services.NotFriendsError as error:
        raise exceptions.NotFound(NOT_YOUR_FRIEND) from error
