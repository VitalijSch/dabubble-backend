from datetime import datetime, timedelta

from django.conf import settings
from django.contrib.auth.base_user import AbstractBaseUser
from django.contrib.auth.tokens import PasswordResetTokenGenerator
from django.utils.encoding import force_bytes, force_str
from django.utils.http import base36_to_int, urlsafe_base64_decode, urlsafe_base64_encode

from .models import User


class UnusableLinkError(Exception):
    pass


class LinkTokenGenerator(PasswordResetTokenGenerator):
    def lifetime(self) -> timedelta:
        raise NotImplementedError

    def check_token(self, user: User | None, token: str | None) -> bool:
        if token is None or not super().check_token(user, token):
            return False
        return self.is_within_lifetime(token)

    def is_within_lifetime(self, token: str) -> bool:
        age_in_seconds = self._num_seconds(self._now()) - issue_second_of(token)
        return age_in_seconds <= self.lifetime().total_seconds()


def issue_second_of(token: str) -> int:
    issue_second, _, _ = token.partition("-")
    return base36_to_int(issue_second)


class EmailVerificationTokenGenerator(LinkTokenGenerator):
    key_salt = "apps.users.tokens.EmailVerificationTokenGenerator"

    def lifetime(self) -> timedelta:
        return settings.EMAIL_VERIFICATION_LINK_LIFETIME

    def _make_hash_value(self, user: AbstractBaseUser, timestamp: int) -> str:
        if not isinstance(user, User):
            raise TypeError("Email verification tokens are only made for DABubble users.")
        verified_at: datetime | None = user.email_verified_at
        verified_at_part = (
            "" if verified_at is None else verified_at.replace(microsecond=0, tzinfo=None)
        )
        return f"{user.pk}{user.email}{user.is_active}{verified_at_part}{timestamp}"


class PasswordResetLinkTokenGenerator(LinkTokenGenerator):
    key_salt = "apps.users.tokens.PasswordResetLinkTokenGenerator"

    def lifetime(self) -> timedelta:
        return settings.PASSWORD_RESET_LINK_LIFETIME

    def _make_hash_value(self, user: User, timestamp: int) -> str:
        return f"{super()._make_hash_value(user, timestamp)}{user.is_active}"


class EmailChangeTokenGenerator(LinkTokenGenerator):
    key_salt = "apps.users.tokens.EmailChangeTokenGenerator"

    def lifetime(self) -> timedelta:
        return settings.EMAIL_CHANGE_LINK_LIFETIME

    def _make_hash_value(self, user: User, timestamp: int) -> str:
        return f"{user.pk}{user.email}{user.pending_email}{user.is_active}{timestamp}"


email_verification_token = EmailVerificationTokenGenerator()
password_reset_token = PasswordResetLinkTokenGenerator()
email_change_token = EmailChangeTokenGenerator()


def uid_of(user: User) -> str:
    return urlsafe_base64_encode(force_bytes(user.pk))


def user_with_uid(uid: str) -> User:
    try:
        return User.objects.get(pk=user_id_in(uid))
    except (OverflowError, User.DoesNotExist) as error:
        raise UnusableLinkError from error


def user_id_in(uid: str) -> int:
    try:
        return int(force_str(urlsafe_base64_decode(uid)))
    except ValueError as error:
        raise UnusableLinkError from error
