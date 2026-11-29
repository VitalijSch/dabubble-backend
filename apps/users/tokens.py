from datetime import datetime

from django.contrib.auth.base_user import AbstractBaseUser
from django.contrib.auth.tokens import PasswordResetTokenGenerator
from django.utils.encoding import force_bytes, force_str
from django.utils.http import urlsafe_base64_decode, urlsafe_base64_encode

from .models import User


class InvalidVerificationLinkError(Exception):
    pass


class EmailVerificationTokenGenerator(PasswordResetTokenGenerator):
    key_salt = "apps.users.tokens.EmailVerificationTokenGenerator"

    def _make_hash_value(self, user: AbstractBaseUser, timestamp: int) -> str:
        if not isinstance(user, User):
            raise TypeError("Email verification tokens are only made for DABubble users.")
        verified_at: datetime | None = user.email_verified_at
        verified_at_part = (
            "" if verified_at is None else verified_at.replace(microsecond=0, tzinfo=None)
        )
        return f"{user.pk}{user.email}{user.is_active}{verified_at_part}{timestamp}"


email_verification_token = EmailVerificationTokenGenerator()


def uid_of(user: User) -> str:
    return urlsafe_base64_encode(force_bytes(user.pk))


def user_with_uid(uid: str) -> User:
    try:
        return User.objects.get(pk=user_id_in(uid))
    except (OverflowError, User.DoesNotExist) as error:
        raise InvalidVerificationLinkError from error


def user_id_in(uid: str) -> int:
    try:
        return int(force_str(urlsafe_base64_decode(uid)))
    except ValueError as error:
        raise InvalidVerificationLinkError from error
