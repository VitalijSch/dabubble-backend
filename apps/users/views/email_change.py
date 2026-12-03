from datetime import timedelta

from django.conf import settings
from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework import exceptions, serializers, status
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView

from apps.core.openapi import (
    RATE_LIMITED,
    validation_error_response,
    validation_or_detail_error_response,
)
from apps.users.models import User
from apps.users.serializers import (
    EMAIL_TAKEN,
    EmailChangeConfirmSerializer,
    EmailChangeSerializer,
)
from apps.users.services import accounts, email_changes, profiles
from apps.users.tokens import UnusableLinkError

from .me import NOT_ALLOWED_TO_EDIT, PROFILE_NOT_EDITABLE, logged_in_user
from .public import PublicView
from .sign_up import LINK_UNUSABLE

WRONG_CREDENTIAL = "Das Passwort ist falsch."
SAME_EMAIL = "Das ist bereits deine E-Mail-Adresse."
LINK_LIFETIME_HOURS = settings.EMAIL_CHANGE_LINK_LIFETIME // timedelta(hours=1)


class EmailChangeView(APIView):
    throttle_classes = (ScopedRateThrottle,)
    throttle_scope = "email_change"

    @extend_schema(
        description=(
            "Ask to change the login email. The current password proves who asks.\n"
            "\n"
            "Nothing changes yet: the new address gets a link to "
            "`{FRONTEND_URL}/confirm-email-change?uid=…&token=…` "
            f"(valid for {LINK_LIFETIME_HOURS} hours, works once), and `pending_email` in `me/` "
            "shows the address until the link is used. Asking again replaces the waiting "
            "address and makes the older link unusable. Until then the user logs in with the "
            "current email.\n"
            "\n"
            "Needs the `X-CSRFToken` header (see `auth/csrf/`)."
        ),
        request=EmailChangeSerializer,
        responses={
            202: OpenApiResponse(description="Accepted; the link is on its way to the new email."),
            400: validation_error_response(EmailChangeSerializer),
            403: NOT_ALLOWED_TO_EDIT,
            429: RATE_LIMITED,
        },
    )
    def post(self, request: Request) -> Response:
        serializer = EmailChangeSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        change = email_changes.EmailChange(**serializer.validated_data)
        request_email_change_or_explain(logged_in_user(request), change)
        return Response(status=status.HTTP_202_ACCEPTED)


class EmailChangeConfirmView(PublicView):
    throttle_scope = "email_change_confirm"

    @extend_schema(
        description=(
            "Change the login email with the `uid` and `token` from the link sent to the new "
            "address. Works without a login, so the link can be opened on any device.\n"
            "\n"
            "From now on the user logs in with the new email; open sessions stay logged in. "
            "The old address gets an email that the email changed."
        ),
        request=EmailChangeConfirmSerializer,
        responses={
            204: OpenApiResponse(description="The new email is the login email now."),
            400: validation_or_detail_error_response(
                EmailChangeConfirmSerializer,
                component_name="EmailChangeConfirmError",
                description="`uid`/`token` missing (field errors), or (`detail`) the link is "
                "invalid, expired or already used, or another account took the email meanwhile.",
            ),
            429: RATE_LIMITED,
        },
    )
    def post(self, request: Request) -> Response:
        serializer = EmailChangeConfirmSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        return confirm_or_explain(**serializer.validated_data)


def request_email_change_or_explain(user: User, change: email_changes.EmailChange) -> None:
    try:
        email_changes.request_email_change(user, change)
    except profiles.ProfileNotEditableError as error:
        raise exceptions.PermissionDenied(PROFILE_NOT_EDITABLE) from error
    except email_changes.WrongPasswordError as error:
        raise serializers.ValidationError({"password": [WRONG_CREDENTIAL]}) from error
    except email_changes.SameEmailError as error:
        raise serializers.ValidationError({"email": [SAME_EMAIL]}) from error
    except accounts.EmailAlreadyTakenError as error:
        raise serializers.ValidationError({"email": [EMAIL_TAKEN]}) from error


def confirm_or_explain(*, uid: str, token: str) -> Response:
    try:
        email_changes.confirm_email_change(uid=uid, token=token)
    except UnusableLinkError:
        return detail_error(LINK_UNUSABLE)
    except accounts.EmailAlreadyTakenError:
        return detail_error(EMAIL_TAKEN)
    return Response(status=status.HTTP_204_NO_CONTENT)


def detail_error(message: str) -> Response:
    return Response({"detail": message}, status=status.HTTP_400_BAD_REQUEST)
