from django.db import models
from drf_spectacular.utils import extend_schema
from rest_framework import generics

from apps.core.openapi import NOT_LOGGED_IN
from apps.friends import selectors
from apps.friends.models import Friendship
from apps.friends.serializers import ReceivedInvitationSerializer, SentInvitationSerializer
from apps.users.views.me import logged_in_user


@extend_schema(
    description=(
        "Invitations other people sent to the logged-in user that wait for an answer, "
        "newest first. `person` is the one who sent it."
    ),
    responses={200: ReceivedInvitationSerializer(many=True), 403: NOT_LOGGED_IN},
)
class ReceivedInvitationsView(generics.ListAPIView[Friendship]):
    serializer_class = ReceivedInvitationSerializer

    def get_queryset(self) -> models.QuerySet[Friendship]:
        return selectors.received_invitations(logged_in_user(self.request))


@extend_schema(
    description=(
        "Invitations the logged-in user sent that wait for an answer, newest first. "
        "`person` is the invited person."
    ),
    responses={200: SentInvitationSerializer(many=True), 403: NOT_LOGGED_IN},
)
class SentInvitationsView(generics.ListAPIView[Friendship]):
    serializer_class = SentInvitationSerializer

    def get_queryset(self) -> models.QuerySet[Friendship]:
        return selectors.sent_invitations(logged_in_user(self.request))
