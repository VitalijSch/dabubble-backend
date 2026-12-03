from dataclasses import dataclass
from urllib.parse import urlsplit

from authlib.common.errors import AuthlibBaseError
from authlib.integrations.base_client import OAuthError
from authlib.integrations.django_client import OAuth
from django.conf import settings
from django.http import HttpRequest
from joserfc.errors import JoseError
from rest_framework import serializers

from .models import EMAIL_MAX_LENGTH, GOOGLE_PICTURE_URL_MAX_LENGTH, GOOGLE_SUB_MAX_LENGTH

AUTHORIZATION_URL = "https://accounts.google.com/o/oauth2/v2/auth"
CODE_EXCHANGE_URL = "https://oauth2.googleapis.com/token"
JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
ISSUER = "https://accounts.google.com"
ISSUER_WITHOUT_SCHEME = "accounts.google.com"
SCOPES = "openid email profile"
SIGNING_ALGORITHMS = ["RS256"]
TIMEOUT_SECONDS = 10
CANCELLED_AT_GOOGLE = "access_denied"
PICTURE_SCHEME = "https"
PICTURE_HOST_SUFFIX = ".googleusercontent.com"
NO_PICTURE = ""
GOOGLE_FAILURES = (AuthlibBaseError, JoseError, OSError)
ID_TOKEN_CHECKS = {
    "iss": {"essential": True, "values": [ISSUER, ISSUER_WITHOUT_SCHEME]},
    "aud": {"essential": True, "value": settings.GOOGLE_CLIENT_ID},
}


class GoogleLoginCancelledError(Exception):
    pass


class GoogleLoginFailedError(Exception):
    pass


@dataclass(frozen=True)
class GoogleAccount:
    sub: str
    email: str
    is_email_verified: bool
    name: str
    picture_url: str


class GoogleClaimsSerializer(serializers.Serializer[dict[str, object]]):
    sub = serializers.CharField(max_length=GOOGLE_SUB_MAX_LENGTH)
    email = serializers.EmailField(max_length=EMAIL_MAX_LENGTH)
    email_verified = serializers.BooleanField()
    name = serializers.CharField(required=False, allow_blank=True, default="")
    picture = serializers.CharField(required=False, allow_blank=True, default=NO_PICTURE)

    def validate_picture(self, value: str) -> str:
        if not is_usable_picture_url(value):
            return NO_PICTURE
        return value


def is_usable_picture_url(url: str) -> bool:
    return len(url) <= GOOGLE_PICTURE_URL_MAX_LENGTH and is_on_google_picture_host(url)


def is_on_google_picture_host(url: str) -> bool:
    address = urlsplit(url)
    host = address.hostname or ""
    return address.scheme == PICTURE_SCHEME and host.endswith(PICTURE_HOST_SUFFIX)


google = OAuth().register(
    name="google",
    client_id=settings.GOOGLE_CLIENT_ID,
    client_secret=settings.GOOGLE_CLIENT_SECRET,
    authorize_url=AUTHORIZATION_URL,
    access_token_url=CODE_EXCHANGE_URL,
    jwks_uri=JWKS_URL,
    id_token_signing_alg_values_supported=SIGNING_ALGORITHMS,
    client_kwargs={
        "scope": SCOPES,
        "code_challenge_method": "S256",
        "default_timeout": TIMEOUT_SECONDS,
    },
)


def sign_in_page_url(request: HttpRequest, callback_url: str) -> str:
    authorization = google.create_authorization_url(callback_url)
    google.save_authorize_data(request, redirect_uri=callback_url, **authorization)
    return str(authorization["url"])


def account_from_callback(request: HttpRequest) -> GoogleAccount:
    return account_from_claims(verified_claims_from_callback(request))


def verified_claims_from_callback(request: HttpRequest) -> object:
    try:
        tokens = google.authorize_access_token(request, claims_options=ID_TOKEN_CHECKS)
    except OAuthError as error:
        raise failure_of(error) from error
    except GOOGLE_FAILURES as error:
        raise GoogleLoginFailedError(f"Google's answer could not be checked: {error!r}") from error
    return tokens.get("userinfo")


def failure_of(error: OAuthError) -> Exception:
    if error.error == CANCELLED_AT_GOOGLE:
        return GoogleLoginCancelledError()
    return GoogleLoginFailedError(
        f"The OAuth answer was refused: {error.error} {error.description}"
    )


def account_from_claims(claims: object) -> GoogleAccount:
    checked = GoogleClaimsSerializer(data=claims)
    if not checked.is_valid():
        raise GoogleLoginFailedError(f"Google's ID token lacks what we need: {checked.errors}")
    return GoogleAccount(
        sub=checked.validated_data["sub"],
        email=checked.validated_data["email"],
        is_email_verified=checked.validated_data["email_verified"],
        name=checked.validated_data["name"],
        picture_url=checked.validated_data["picture"],
    )
