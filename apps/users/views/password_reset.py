from django.conf import settings
from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework import status
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle

from apps.core.csrf import HasValidCsrfToken
from apps.core.openapi import (
    CSRF_CHECK_FAILED,
    RATE_LIMITED,
    validation_error_response,
    validation_or_detail_error_response,
)
from apps.users import selectors
from apps.users.serializers import (
    PasswordResetLinkSerializer,
    PasswordResetRequestSerializer,
    PasswordResetSerializer,
)
from apps.users.services import passwords
from apps.users.throttling import PasswordResetEmailRateThrottle
from apps.users.tokens import UnusableLinkError

from .public import PublicView
from .sign_up import LINK_UNUSABLE

LINK_LIFETIME_MINUTES = int(settings.PASSWORD_RESET_LINK_LIFETIME.total_seconds()) // 60


class PasswordResetRequestView(PublicView):
    permission_classes = (HasValidCsrfToken,)
    throttle_classes = (ScopedRateThrottle, PasswordResetEmailRateThrottle)
    throttle_scope = "password_reset"

    @extend_schema(
        description=(
            "Ask for an email with a link to set a new password.\n"
            "\n"
            "The answer is the same whether or not an account exists, so nobody can find out "
            "who has one. Show a neutral message like "
            '"If an account exists for this email, we sent a link."\n'
            "\n"
            "What arrives depends on the account: a reset link to "
            "`{FRONTEND_URL}/reset-password?uid=…&token=…` "
            f"(valid for {LINK_LIFETIME_MINUTES} minutes, works once); "
            "the verification email again if the email is not verified yet; "
            'a "sign in with Google" hint for Google accounts without a password; '
            "nothing for unknown, guest or deactivated accounts.\n"
            "\n"
            "Needs the `X-CSRFToken` header (see `auth/csrf/`)."
        ),
        request=PasswordResetRequestSerializer,
        responses={
            202: OpenApiResponse(description="Accepted; an email is on its way if it applies."),
            400: validation_error_response(PasswordResetRequestSerializer),
            403: CSRF_CHECK_FAILED,
            429: RATE_LIMITED,
        },
    )
    def post(self, request: Request) -> Response:
        serializer = PasswordResetRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        passwords.request_password_reset(serializer.validated_data["email"])
        return Response(status=status.HTTP_202_ACCEPTED)


class PasswordResetCheckView(PublicView):
    throttle_scope = "password_reset_link"

    @extend_schema(
        description=(
            "Check the `uid` and `token` from the reset link without using it up.\n"
            "\n"
            'Call it when the reset page opens, so the user sees "link expired" '
            "before typing a new password."
        ),
        request=PasswordResetLinkSerializer,
        responses={
            204: OpenApiResponse(description="The link can be used to set a new password."),
            400: validation_or_detail_error_response(
                PasswordResetLinkSerializer,
                component_name="PasswordResetLinkError",
                description="`uid`/`token` missing (field errors) or the link is invalid, "
                "expired or already used (`detail`).",
            ),
            429: RATE_LIMITED,
        },
    )
    def post(self, request: Request) -> Response:
        serializer = PasswordResetLinkSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        return check_or_explain(**serializer.validated_data)


class PasswordResetConfirmView(PublicView):
    permission_classes = (HasValidCsrfToken,)
    throttle_scope = "password_reset_link"

    @extend_schema(
        description=(
            "Set a new password with the `uid` and `token` from the reset link.\n"
            "\n"
            "The link works once. Every session of the user ends, this browser is not logged "
            "in, and the user gets an email that the password changed. "
            "Send the user to the login page afterwards.\n"
            "\n"
            "Needs the `X-CSRFToken` header (see `auth/csrf/`)."
        ),
        request=PasswordResetSerializer,
        responses={
            204: OpenApiResponse(description="The new password is set."),
            400: validation_or_detail_error_response(
                PasswordResetSerializer,
                component_name="PasswordResetError",
                description="Fields missing or the new password is too weak (field errors), "
                "or the link is invalid, expired or already used (`detail`).",
            ),
            403: CSRF_CHECK_FAILED,
            429: RATE_LIMITED,
        },
    )
    def post(self, request: Request) -> Response:
        serializer = PasswordResetSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        return reset_or_explain(passwords.PasswordReset(**serializer.validated_data))


def check_or_explain(*, uid: str, token: str) -> Response:
    try:
        selectors.user_for_password_reset_link(uid=uid, token=token)
    except UnusableLinkError:
        return link_unusable()
    return Response(status=status.HTTP_204_NO_CONTENT)


def reset_or_explain(reset: passwords.PasswordReset) -> Response:
    try:
        passwords.reset_password(reset)
    except UnusableLinkError:
        return link_unusable()
    except passwords.NewPasswordRefusedError as error:
        return Response({"new_password": error.reasons}, status=status.HTTP_400_BAD_REQUEST)
    return Response(status=status.HTTP_204_NO_CONTENT)


def link_unusable() -> Response:
    return Response({"detail": LINK_UNUSABLE}, status=status.HTTP_400_BAD_REQUEST)
