from django.db import models
from drf_spectacular.utils import extend_schema
from rest_framework import generics

from apps.core.openapi import NOT_LOGGED_IN
from apps.friends import selectors
from apps.users.models import User
from apps.users.serializers import PublicProfileSerializer
from apps.users.views.me import logged_in_user


@extend_schema(
    description=(
        "The logged-in user's friends, sorted by name: everyone who accepted an invitation "
        "from them or whose invitation they accepted. Only these users are visible to them."
    ),
    responses={200: PublicProfileSerializer(many=True), 403: NOT_LOGGED_IN},
)
class FriendsView(generics.ListAPIView[User]):
    serializer_class = PublicProfileSerializer

    def get_queryset(self) -> models.QuerySet[User]:
        return selectors.visible_users(logged_in_user(self.request))
