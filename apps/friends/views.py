from django.db import models
from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework import exceptions, generics, serializers, status
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView

from apps.core.openapi import (
    NOT_LOGGED_IN,
    RATE_LIMITED,
    ErrorDetailSerializer,
    validation_error_response,
)
from apps.friends import selectors, services
from apps.friends.models import Friendship
from apps.friends.serializers import (
    InvitationRequestSerializer,
    ReceivedInvitationSerializer,
    SentInvitationSerializer,
)
from apps.users.models import User
from apps.users.views.me import logged_in_user

REFUSAL_REASONS: dict[type[services.InvitationRefusedError], str] = {
    services.NoAccountToInviteError: "Wir haben kein Konto mit dieser E-Mail-Adresse gefunden.",
    services.InvitingYourselfError: "Du kannst dich nicht selbst einladen.",
    services.AlreadyFriendsError: "Ihr seid bereits befreundet.",
    services.AlreadyInvitedError: "Du hast diese Person bereits eingeladen.",
}

GUESTS_CANNOT_INVITE = "Gäste können keine Freunde einladen."
INVITATION_NOT_FOUND = "Diese Einladung gibt es nicht mehr oder sie ist nicht an dich."
NOT_YOUR_INVITATION = "Diese Einladung gibt es nicht mehr oder sie gehört nicht zu dir."

NOT_ALLOWED_TO_INVITE = OpenApiResponse(
    response=ErrorDetailSerializer,
    description=(
        "Not logged in, the CSRF check failed, or the user is a guest. Guests are temporary "
        "and can't send invitations."
    ),
)

NOT_LOGGED_IN_OR_CSRF_CHECK_FAILED = OpenApiResponse(
    response=ErrorDetailSerializer,
    description="Not logged in, or the CSRF check failed.",
)


class InvitationsView(APIView):
    throttle_classes = (ScopedRateThrottle,)
    throttle_scope = "friend_invitation"

    @extend_schema(
        description=(
            "Invite someone to be friends by the exact email of their account: the login email, "
            "or the Google email of a Google account. Both see each other once the invited "
            "person accepts.\n"
            "\n"
            "When that person already invited the logged-in user, their invitation is accepted "
            "instead and the answer is `200`. Guests and accounts that are not active can't be "
            "invited. Every request counts towards the rate limit, refused ones too.\n"
            "\n"
            "Needs the `X-CSRFToken` header (see `auth/csrf/`)."
        ),
        request=InvitationRequestSerializer,
        responses={
            201: OpenApiResponse(
                response=SentInvitationSerializer,
                description="Invitation sent. It waits for the other person to accept.",
            ),
            200: OpenApiResponse(
                response=ReceivedInvitationSerializer,
                description="The other person's invitation was accepted. You are friends now.",
            ),
            400: validation_error_response(InvitationRequestSerializer),
            403: NOT_ALLOWED_TO_INVITE,
            429: RATE_LIMITED,
        },
    )
    def post(self, request: Request) -> Response:
        serializer = InvitationRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        email = serializer.validated_data["email"]
        friendship = send_or_accept_or_explain(logged_in_user(request), email)
        return answer_with(friendship, request)


def send_or_accept_or_explain(user: User, email: str) -> Friendship:
    try:
        return services.send_or_accept_invitation(user, email)
    except services.GuestsCannotInviteError as error:
        raise exceptions.PermissionDenied(GUESTS_CANNOT_INVITE) from error
    except services.InvitationRefusedError as error:
        raise serializers.ValidationError({"email": [REFUSAL_REASONS[type(error)]]}) from error


def answer_with(friendship: Friendship, request: Request) -> Response:
    context = {"request": request}
    if friendship.accepted_at is None:
        sent = SentInvitationSerializer(friendship, context=context)
        return Response(sent.data, status=status.HTTP_201_CREATED)
    return Response(ReceivedInvitationSerializer(friendship, context=context).data)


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


class AcceptInvitationView(APIView):
    @extend_schema(
        description=(
            "Accept an invitation the logged-in user received. Both see each other from now on.\n"
            "\n"
            "Needs the `X-CSRFToken` header (see `auth/csrf/`)."
        ),
        request=None,
        responses={
            200: OpenApiResponse(
                response=ReceivedInvitationSerializer,
                description="Accepted. You are friends now.",
            ),
            403: NOT_LOGGED_IN_OR_CSRF_CHECK_FAILED,
            404: OpenApiResponse(
                response=ErrorDetailSerializer,
                description=(
                    "No waiting invitation with this ID was sent to the logged-in user: it never "
                    "existed, was withdrawn, was already accepted, or is someone else's."
                ),
            ),
        },
    )
    def post(self, request: Request, invitation_id: int) -> Response:
        invitation = accept_or_explain(logged_in_user(request), invitation_id)
        return Response(ReceivedInvitationSerializer(invitation, context={"request": request}).data)


def accept_or_explain(user: User, invitation_id: int) -> Friendship:
    try:
        return services.accept_invitation(user, invitation_id)
    except services.InvitationNotFoundError as error:
        raise exceptions.NotFound(INVITATION_NOT_FOUND) from error


class InvitationView(APIView):
    @extend_schema(
        description=(
            "Decline an invitation the logged-in user received, or withdraw one they sent. "
            "The invitation is deleted, so either person can invite again later.\n"
            "\n"
            "Needs the `X-CSRFToken` header (see `auth/csrf/`)."
        ),
        responses={
            204: OpenApiResponse(description="Declined or withdrawn."),
            403: NOT_LOGGED_IN_OR_CSRF_CHECK_FAILED,
            404: OpenApiResponse(
                response=ErrorDetailSerializer,
                description=(
                    "No waiting invitation with this ID between the logged-in user and someone "
                    "else: it never existed, was already answered, or is someone else's."
                ),
            ),
        },
    )
    def delete(self, request: Request, invitation_id: int) -> Response:
        decline_or_withdraw_or_explain(logged_in_user(request), invitation_id)
        return Response(status=status.HTTP_204_NO_CONTENT)


def decline_or_withdraw_or_explain(user: User, invitation_id: int) -> None:
    try:
        services.decline_or_withdraw_invitation(user, invitation_id)
    except services.InvitationNotFoundError as error:
        raise exceptions.NotFound(NOT_YOUR_INVITATION) from error
