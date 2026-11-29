from drf_spectacular.utils import OpenApiResponse, extend_schema, extend_schema_view
from rest_framework import exceptions, generics, permissions, status
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView

from apps.core.openapi import (
    NOT_LOGGED_IN,
    RATE_LIMITED,
    validation_error_response,
    validation_or_detail_error_response,
)

from . import services
from .models import User
from .serializers import (
    RegisterDetailsSerializer,
    RegisterSerializer,
    UserSerializer,
    VerifyEmailSerializer,
)


@extend_schema_view(
    get=extend_schema(
        description="The currently logged-in user.",
        responses={200: UserSerializer, 403: NOT_LOGGED_IN},
    )
)
class MeView(generics.RetrieveAPIView[User]):
    serializer_class = UserSerializer

    def get_object(self) -> User:
        user = self.request.user
        if not isinstance(user, User):
            raise exceptions.NotAuthenticated
        return user


class RegisterView(APIView):
    authentication_classes = ()
    permission_classes = (permissions.AllowAny,)
    throttle_classes = (ScopedRateThrottle,)
    throttle_scope = "register"

    @extend_schema(
        description="Create an account. The user must confirm their email before they can log in.",
        request=RegisterSerializer,
        responses={
            201: OpenApiResponse(
                response=UserSerializer,
                description="Account created; a confirmation email is on its way.",
            ),
            400: validation_error_response(RegisterSerializer),
            429: RATE_LIMITED,
        },
    )
    def post(self, request: Request) -> Response:
        serializer = RegisterSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = services.register_user(services.SignUp(**serializer.validated_data))
        return Response(
            UserSerializer(user, context={"request": request}).data,
            status=status.HTTP_201_CREATED,
        )


class RegisterValidateView(APIView):
    authentication_classes = ()
    permission_classes = (permissions.AllowAny,)
    throttle_classes = (ScopedRateThrottle,)
    throttle_scope = "register_validate"

    @extend_schema(
        description=(
            "Check the first sign-up step (name, email, password, privacy policy) without saving.\n"
            "\n"
            'The frontend calls this on "Weiter", before the avatar step, '
            "so the user sees problems like\n"
            '"email already in use" right away. '
            "`register` checks everything again: this is only a preview."
        ),
        request=RegisterDetailsSerializer,
        responses={
            204: OpenApiResponse(description="The details are valid; continue to the avatar step."),
            400: validation_error_response(RegisterDetailsSerializer),
            429: RATE_LIMITED,
        },
    )
    def post(self, request: Request) -> Response:
        RegisterDetailsSerializer(data=request.data).is_valid(raise_exception=True)
        return Response(status=status.HTTP_204_NO_CONTENT)


class VerifyEmailView(APIView):
    authentication_classes = ()
    permission_classes = (permissions.AllowAny,)
    throttle_classes = (ScopedRateThrottle,)
    throttle_scope = "verify_email"

    @extend_schema(
        description="Confirm the email address with the `uid` and `token` from the email link.",
        request=VerifyEmailSerializer,
        responses={
            204: OpenApiResponse(description="Email confirmed; the account is active."),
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
        if services.verify_email(**serializer.validated_data) is None:
            return Response(
                {"detail": "Dieser Link ist ungültig, abgelaufen oder wurde bereits verwendet."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        return Response(status=status.HTTP_204_NO_CONTENT)
