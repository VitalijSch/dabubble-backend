from datetime import timedelta

from django.conf import settings
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import ensure_csrf_cookie
from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework import permissions, status
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView

from apps.core.csrf import HasValidCsrfToken
from apps.core.openapi import CSRF_CHECK_FAILED, RATE_LIMITED, validation_or_detail_error_response
from apps.users import services
from apps.users.serializers import LoginSerializer, UserSerializer
from apps.users.throttling import LoginEmailRateThrottle

from .public import PublicView

WRONG_CREDENTIALS = "E-Mail-Adresse oder Passwort ist falsch."
EMAIL_NOT_VERIFIED = (
    "Bitte bestätige zuerst deine E-Mail-Adresse. Den Link findest du in unserer E-Mail."
)
GUEST_ACCOUNT_LIFETIME_HOURS = settings.GUEST_ACCOUNT_LIFETIME // timedelta(hours=1)


class CsrfView(PublicView):
    @extend_schema(
        description=(
            "Set the `csrftoken` cookie. Call it once before the first `POST` "
            "(for example before logging in) and send the cookie's value as `X-CSRFToken`."
        ),
        request=None,
        responses={204: OpenApiResponse(description="The `csrftoken` cookie is set.")},
    )
    @method_decorator(ensure_csrf_cookie)
    def get(self, request: Request) -> Response:
        return Response(status=status.HTTP_204_NO_CONTENT)


class LoginView(PublicView):
    permission_classes = (HasValidCsrfToken,)
    throttle_classes = (ScopedRateThrottle, LoginEmailRateThrottle)
    throttle_scope = "login"

    @extend_schema(
        description=(
            "Log in with email and password and start a session (`sessionid` cookie).\n"
            "\n"
            "Needs the `X-CSRFToken` header (see `auth/csrf/`). "
            "Logging in changes the CSRF token, so read the cookie again for every request."
        ),
        request=LoginSerializer,
        responses={
            200: OpenApiResponse(response=UserSerializer, description="Logged in."),
            400: validation_or_detail_error_response(
                LoginSerializer,
                component_name="LoginError",
                description="`email`/`password` missing or malformed (field errors), "
                "or the login failed (`detail`): wrong email or password, "
                "or the email address is not verified yet.",
            ),
            403: CSRF_CHECK_FAILED,
            429: RATE_LIMITED,
        },
    )
    def post(self, request: Request) -> Response:
        serializer = LoginSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        return log_in_or_explain(request, services.Credentials(**serializer.validated_data))


class GuestLoginView(PublicView):
    permission_classes = (HasValidCsrfToken,)
    throttle_scope = "guest_login"

    @extend_schema(
        description=(
            "Log in as a guest, without an account, and start a session (`sessionid` cookie).\n"
            "\n"
            'Every guest gets a temporary account named "Gast" (`is_guest: true`). '
            "Calling it again while logged in as a guest keeps the same guest. "
            f"The session and the guest account end {GUEST_ACCOUNT_LIFETIME_HOURS} hours after "
            "the guest login; "
            "logging out ends the session right away.\n"
            "\n"
            "Needs the `X-CSRFToken` header (see `auth/csrf/`). "
            "Logging in changes the CSRF token, so read the cookie again for every request."
        ),
        request=None,
        responses={
            200: OpenApiResponse(response=UserSerializer, description="Logged in as a guest."),
            403: CSRF_CHECK_FAILED,
            429: RATE_LIMITED,
        },
    )
    def post(self, request: Request) -> Response:
        guest = services.log_in_as_guest(request)
        return Response(UserSerializer(guest, context={"request": request}).data)


class LogoutView(APIView):
    permission_classes = (permissions.AllowAny,)

    @extend_schema(
        description="End the session. Succeeds even when nobody is logged in.",
        request=None,
        responses={
            204: OpenApiResponse(description="Logged out."),
            403: CSRF_CHECK_FAILED,
        },
    )
    def post(self, request: Request) -> Response:
        services.log_out(request)
        return Response(status=status.HTTP_204_NO_CONTENT)


def log_in_or_explain(request: Request, credentials: services.Credentials) -> Response:
    try:
        user = services.log_in(request, credentials)
    except services.WrongCredentialsError:
        return refused(WRONG_CREDENTIALS)
    except services.EmailNotVerifiedError:
        return refused(EMAIL_NOT_VERIFIED)
    return Response(UserSerializer(user, context={"request": request}).data)


def refused(reason: str) -> Response:
    return Response({"detail": reason}, status=status.HTTP_400_BAD_REQUEST)
