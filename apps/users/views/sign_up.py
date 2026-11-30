from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework import serializers, status
from rest_framework.request import Request
from rest_framework.response import Response

from apps.core.openapi import (
    RATE_LIMITED,
    validation_error_response,
    validation_or_detail_error_response,
)
from apps.users import services
from apps.users.models import User
from apps.users.serializers import (
    EMAIL_TAKEN,
    SignUpDetailsSerializer,
    SignUpSerializer,
    UserSerializer,
    VerifyEmailSerializer,
)
from apps.users.tokens import InvalidVerificationLinkError

from .public import PublicView

LINK_UNUSABLE = "Dieser Link ist ungültig, abgelaufen oder wurde bereits verwendet."


class SignUpView(PublicView):
    throttle_scope = "sign_up"

    @extend_schema(
        description="Create an account. The user must verify their email before they can log in.",
        request=SignUpSerializer,
        responses={
            201: OpenApiResponse(
                response=UserSerializer,
                description="Account created; a verification email is on its way.",
            ),
            400: validation_error_response(SignUpSerializer),
            429: RATE_LIMITED,
        },
    )
    def post(self, request: Request) -> Response:
        serializer = SignUpSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = create_account_or_explain(services.SignUp(**serializer.validated_data))
        return Response(
            UserSerializer(user, context={"request": request}).data,
            status=status.HTTP_201_CREATED,
        )


class SignUpCheckView(PublicView):
    throttle_scope = "sign_up_check"

    @extend_schema(
        description=(
            "Check the first sign-up step (name, email, password, privacy policy) without saving.\n"
            "\n"
            'The frontend calls this on "Weiter", before the avatar step, '
            "so the user sees problems like\n"
            '"email already in use" right away. '
            "`sign-up` checks everything again: this is only a preview."
        ),
        request=SignUpDetailsSerializer,
        responses={
            204: OpenApiResponse(description="The details are valid; continue to the avatar step."),
            400: validation_error_response(SignUpDetailsSerializer),
            429: RATE_LIMITED,
        },
    )
    def post(self, request: Request) -> Response:
        SignUpDetailsSerializer(data=request.data).is_valid(raise_exception=True)
        return Response(status=status.HTTP_204_NO_CONTENT)


class VerifyEmailView(PublicView):
    throttle_scope = "verify_email"

    @extend_schema(
        description="Verify the email address with the `uid` and `token` from the email link.",
        request=VerifyEmailSerializer,
        responses={
            204: OpenApiResponse(description="Email verified; the account is active."),
            400: validation_or_detail_error_response(
                VerifyEmailSerializer,
                component_name="VerifyEmailError",
                description="`uid`/`token` missing (field errors) or the link is invalid, expired "
                "or already used (`detail`).",
            ),
            429: RATE_LIMITED,
        },
    )
    def post(self, request: Request) -> Response:
        serializer = VerifyEmailSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        return verify_or_explain(**serializer.validated_data)


def create_account_or_explain(sign_up: services.SignUp) -> User:
    try:
        return services.create_account(sign_up)
    except services.EmailAlreadyTakenError as error:
        raise serializers.ValidationError({"email": [EMAIL_TAKEN]}) from error


def verify_or_explain(*, uid: str, token: str) -> Response:
    try:
        services.verify_email(uid=uid, token=token)
    except InvalidVerificationLinkError:
        return Response({"detail": LINK_UNUSABLE}, status=status.HTTP_400_BAD_REQUEST)
    return Response(status=status.HTTP_204_NO_CONTENT)
