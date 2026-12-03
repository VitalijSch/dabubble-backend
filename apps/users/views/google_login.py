import logging
from enum import StrEnum

from django.urls import reverse
from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework import status
from rest_framework.exceptions import Throttled
from rest_framework.request import Request
from rest_framework.response import Response

from apps.core.frontend import frontend_link
from apps.users import google
from apps.users.services import google_accounts

from .public import PublicView

FRONTEND_GOOGLE_LOGIN_PATH = "/login/google"
logger = logging.getLogger(__name__)


class GoogleLoginError(StrEnum):
    CANCELLED = "cancelled"
    EMAIL_NOT_VERIFIED = "emailNotVerified"
    TOO_MANY_REQUESTS = "tooManyRequests"
    FAILED = "failed"


ERROR_REASONS = ", ".join(f"`{reason}`" for reason in GoogleLoginError)
BACK_TO_THE_FRONTEND = OpenApiResponse(
    description=(
        f"Back to the frontend: `{{FRONTEND_URL}}{FRONTEND_GOOGLE_LOGIN_PATH}?result=success` "
        f"when logged in, otherwise `{{FRONTEND_URL}}{FRONTEND_GOOGLE_LOGIN_PATH}?error=<reason>` "
        f"with one of {ERROR_REASONS}."
    )
)


class GoogleRedirectView(PublicView):
    throttle_scope = "google_login"

    def handle_exception(self, exc: Exception) -> Response:
        if isinstance(exc, Throttled):
            return back_to_frontend_with(GoogleLoginError.TOO_MANY_REQUESTS)
        return super().handle_exception(exc)


class GoogleLoginView(GoogleRedirectView):
    @extend_schema(
        description=(
            "Start logging in with Google. The frontend's Google button is a plain link here: "
            "the browser is sent to Google, and Google sends it back to `auth/google/callback/`.\n"
            "\n"
            "Rate limited together with the callback; when the limit is reached, the browser "
            "goes back to the frontend with `error=tooManyRequests`."
        ),
        request=None,
        responses={
            302: OpenApiResponse(
                description="To Google's sign-in page, or back to the frontend when rate limited."
            )
        },
    )
    def get(self, request: Request) -> Response:
        callback_url = request.build_absolute_uri(reverse("users:google-callback"))
        return redirect_to(google.sign_in_page_url(request, callback_url))


class GoogleCallbackView(GoogleRedirectView):
    @extend_schema(
        description=(
            "Where Google sends the browser back to. Checks Google's answer, logs in "
            "(`sessionid` cookie) and sends the browser back to the frontend. "
            "Not called by the frontend itself.\n"
            "\n"
            "A Google account is found by its Google ID; otherwise a new one is created when "
            "Google verified the email. Google accounts are separate from email accounts, even "
            "with the same email: a Google login never links or changes an email account. "
            "Every Google login takes the current email, name and profile picture from "
            "Google: `avatar` is the address of Google's picture, or `default_avatar` is "
            "`avatar_0` when Google has none or it can't be used. "
            "Logging in changes the CSRF token, so read the cookie again."
        ),
        request=None,
        responses={302: BACK_TO_THE_FRONTEND},
    )
    def get(self, request: Request) -> Response:
        return log_in_with_google_or_explain(request)


def log_in_with_google_or_explain(request: Request) -> Response:
    try:
        google_accounts.log_in_with_google(request)
    except google.GoogleLoginCancelledError:
        return back_to_frontend_with(GoogleLoginError.CANCELLED)
    except google_accounts.GoogleEmailNotVerifiedError:
        return back_to_frontend_with(GoogleLoginError.EMAIL_NOT_VERIFIED)
    except (google.GoogleLoginFailedError, google_accounts.GoogleAccountRefusedError) as error:
        logger.warning("Google login failed: %s", error)
        return back_to_frontend_with(GoogleLoginError.FAILED)
    return redirect_to(frontend_link(FRONTEND_GOOGLE_LOGIN_PATH, {"result": "success"}))


def back_to_frontend_with(error: GoogleLoginError) -> Response:
    return redirect_to(frontend_link(FRONTEND_GOOGLE_LOGIN_PATH, {"error": error}))


def redirect_to(url: str) -> Response:
    return Response(status=status.HTTP_302_FOUND, headers={"Location": url})
