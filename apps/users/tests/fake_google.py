import base64
import hashlib
import io
import json
import time
from dataclasses import dataclass
from functools import cache
from http import HTTPStatus
from urllib.parse import parse_qsl, urlsplit

import requests
from django.conf import settings
from joserfc import jwt
from joserfc.jwk import RSAKey

from apps.users import google

from .log_in import ADA_EMAIL
from .sign_up import png_bytes

ADA_GOOGLE_SUB = "108374651209384756102"
ADA_GOOGLE_NAME = "Ada Lovelace"
ADA_PICTURE_URL = "https://lh3.googleusercontent.com/a/ada-lovelace=s96-c"
GOOGLE_KEY_ID = "google-key"
STRANGER_KEY_ID = "stranger-key"
ID_TOKEN_LIFETIME_SECONDS = 3600
GOOGLE_ACCESS_TOKEN = "google-access-token"


@cache
def signing_key(key_id: str) -> RSAKey:
    return RSAKey.generate_key(parameters={"kid": key_id})


@dataclass(frozen=True)
class Consent:
    nonce: str
    code_challenge: str
    redirect_uri: str

    def is_redeemed_by(self, form: dict[str, str]) -> bool:
        return (
            form.get("grant_type") == "authorization_code"
            and form.get("redirect_uri") == self.redirect_uri
            and s256(form.get("code_verifier", "")) == self.code_challenge
        )


@dataclass
class Picture:
    content_type: str
    body: bytes
    status: HTTPStatus = HTTPStatus.OK
    is_too_slow: bool = False

    def answer(self) -> requests.Response:
        if self.is_too_slow:
            raise requests.ReadTimeout("Google's picture server did not answer in time.")
        response = requests.Response()
        response.status_code = self.status
        response.headers["Content-Type"] = self.content_type
        response.raw = io.BytesIO(self.body)
        return response


class FakeGoogle:
    def __init__(self) -> None:
        self.person: dict[str, object] = {
            "sub": ADA_GOOGLE_SUB,
            "email": ADA_EMAIL,
            "email_verified": True,
            "name": ADA_GOOGLE_NAME,
            "picture": ADA_PICTURE_URL,
        }
        self.picture = Picture(content_type="image/png", body=png_bytes())
        self.requested_urls: list[str] = []
        self.picture_timeout: object = None
        self.id_token_changes: dict[str, object] = {}
        self.signing_key = signing_key(GOOGLE_KEY_ID)
        self.is_reachable = True
        self.answers_with_server_error = False
        self.sends_id_token = True
        self.consents: dict[str, Consent] = {}

    def consent(self, authorization_url: str) -> dict[str, str]:
        request = query_of(authorization_url)
        code = f"code-{len(self.consents)}"
        self.consents[code] = Consent(
            nonce=request["nonce"],
            code_challenge=request["code_challenge"],
            redirect_uri=request["redirect_uri"],
        )
        return {"code": code, "state": request["state"]}

    def answer(self, request: requests.PreparedRequest, **options: object) -> requests.Response:
        self.requested_urls.append(str(request.url))
        if not self.is_reachable:
            raise requests.ConnectionError(f"Google is unreachable: {request.url}")
        if self.answers_with_server_error:
            return json_answer(HTTPStatus.INTERNAL_SERVER_ERROR, {})
        if request.url == google.CODE_EXCHANGE_URL:
            return self.token_answer(request)
        if request.url == google.JWKS_URL:
            return json_answer(HTTPStatus.OK, {"keys": [public_google_key()]})
        if request.url == ADA_PICTURE_URL:
            self.picture_timeout = options.get("timeout")
            return self.picture.answer()
        return json_answer(HTTPStatus.NOT_FOUND, {})

    def token_answer(self, request: requests.PreparedRequest) -> requests.Response:
        if request.headers.get("Authorization") != backend_client_credentials():
            return json_answer(HTTPStatus.UNAUTHORIZED, {"error": "invalid_client"})
        form = form_of(request)
        consent = self.consents.pop(form.get("code", ""), None)
        if consent is None or not consent.is_redeemed_by(form):
            return json_answer(HTTPStatus.BAD_REQUEST, {"error": "invalid_grant"})
        return json_answer(HTTPStatus.OK, self.tokens(consent))

    def tokens(self, consent: Consent) -> dict[str, object]:
        tokens: dict[str, object] = {
            "access_token": GOOGLE_ACCESS_TOKEN,
            "token_type": "Bearer",
            "expires_in": ID_TOKEN_LIFETIME_SECONDS,
        }
        if self.sends_id_token:
            tokens["id_token"] = self.id_token(consent.nonce)
        return tokens

    def id_token(self, nonce: str) -> str:
        now = int(time.time())
        standard_claims: dict[str, object] = {
            "iss": google.ISSUER,
            "aud": settings.GOOGLE_CLIENT_ID,
            "iat": now,
            "exp": now + ID_TOKEN_LIFETIME_SECONDS,
            "nonce": nonce,
        }
        claims = standard_claims | self.person | self.id_token_changes
        header = {"alg": "RS256", "kid": self.signing_key.kid}
        return jwt.encode(header, claims, self.signing_key)


def public_google_key() -> dict[str, object]:
    return dict(signing_key(GOOGLE_KEY_ID).as_dict(private=False))


def backend_client_credentials() -> str:
    pair = f"{settings.GOOGLE_CLIENT_ID}:{settings.GOOGLE_CLIENT_SECRET}"
    return f"Basic {base64.b64encode(pair.encode()).decode()}"


def s256(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).decode().rstrip("=")


def query_of(url: str) -> dict[str, str]:
    return dict(parse_qsl(urlsplit(url).query))


def form_of(request: requests.PreparedRequest) -> dict[str, str]:
    body = request.body
    if isinstance(body, bytes):
        return dict(parse_qsl(body.decode()))
    if isinstance(body, str):
        return dict(parse_qsl(body))
    return {}


def json_answer(status: HTTPStatus, body: dict[str, object]) -> requests.Response:
    response = requests.Response()
    response.status_code = status
    response.headers["Content-Type"] = "application/json"
    response.raw = io.BytesIO(json.dumps(body).encode())
    return response
