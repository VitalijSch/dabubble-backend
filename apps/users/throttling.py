from django.utils.crypto import salted_hmac
from rest_framework.request import Request
from rest_framework.throttling import SimpleRateThrottle
from rest_framework.views import APIView

from .models import normalized_email

EMAIL_HASH_SALT = "apps.users.throttling.LoginEmailRateThrottle"


class EmailRateThrottle(SimpleRateThrottle):
    def get_cache_key(self, request: Request, _view: APIView) -> str | None:
        email = email_sent_in(request)
        if not email:
            return None
        return self.cache_format % {"scope": self.scope, "ident": hashed(email)}


class LoginEmailRateThrottle(EmailRateThrottle):
    scope = "login_email"


class PasswordResetEmailRateThrottle(EmailRateThrottle):
    scope = "password_reset_email"


def email_sent_in(request: Request) -> str:
    body = request.data
    sent = body.get("email") if isinstance(body, dict) else ""
    return normalized_email(sent) if isinstance(sent, str) else ""


def hashed(email: str) -> str:
    return salted_hmac(EMAIL_HASH_SALT, email, algorithm="sha256").hexdigest()
