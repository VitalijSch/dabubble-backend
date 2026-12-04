from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework import exceptions, status
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.core.openapi import ErrorDetailSerializer
from apps.friends import services
from apps.friends.models import Friendship
from apps.friends.serializers import ReceivedInvitationSerializer
from apps.users.models import User
from apps.users.views.me import logged_in_user

INVITATION_NOT_FOUND = "Diese Einladung gibt es nicht mehr oder sie ist nicht an dich."
NOT_YOUR_INVITATION = "Diese Einladung gibt es nicht mehr oder sie gehört nicht zu dir."

NOT_LOGGED_IN_OR_CSRF_CHECK_FAILED = OpenApiResponse(
    response=ErrorDetailSerializer,
    description="Not logged in, or the CSRF check failed.",
)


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
