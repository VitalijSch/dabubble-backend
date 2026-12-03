from django.db import models

from .models import User, normalized_email
from .tokens import UnusableLinkError, password_reset_token, user_with_uid


def is_deactivated(member: User) -> bool:
    return not member.is_active and member.email_verified_at is not None


def is_unfinished_sign_up(member: User) -> bool:
    return not member.is_active and member.email_verified_at is None


def can_edit_profile(member: User) -> bool:
    return not member.is_guest and not member.google_sub


def password_reset_recipients(email: str) -> models.QuerySet[User]:
    email_account = User.objects.filter(email=normalized_email(email))
    if email_account.exists():
        return email_account
    return User.objects.filter(google_email=normalized_email(email))


def user_for_password_reset_link(*, uid: str, token: str) -> User:
    user = user_with_uid(uid)
    if not password_reset_token.check_token(user, token):
        raise UnusableLinkError
    return user
