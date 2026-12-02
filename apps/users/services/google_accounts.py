import logging

from django.contrib import auth
from django.db import transaction
from django.http import HttpRequest
from django.utils import timezone

from apps.users import google, google_pictures
from apps.users.models import FULL_NAME_MAX_LENGTH, DefaultAvatar, User, normalized_email
from apps.users.selectors import is_deactivated, is_unfinished_sign_up

from .accounts import activate

DEFAULT_GOOGLE_AVATAR: dict[str, object] = {"default_avatar": DefaultAvatar.AVATAR_0}
logger = logging.getLogger(__name__)


class GoogleEmailNotVerifiedError(Exception):
    pass


class GoogleAccountRefusedError(Exception):
    pass


def log_in_with_google(request: HttpRequest) -> User:
    user = find_or_create_google_user(google.account_from_callback(request))
    auth.login(request, user)
    return user


def find_or_create_google_user(account: google.GoogleAccount) -> User:
    if not account.is_email_verified:
        raise GoogleEmailNotVerifiedError
    with transaction.atomic():
        user = user_with_google_sub(account)
    if not user.is_active:
        raise GoogleAccountRefusedError(f"User {user.pk} is deactivated.")
    return user


def user_with_google_sub(account: google.GoogleAccount) -> User:
    try:
        return User.objects.get(google_sub=account.sub)
    except User.DoesNotExist:
        return link_or_create_google_user(account)


def link_or_create_google_user(account: google.GoogleAccount) -> User:
    try:
        member = User.objects.get(email=normalized_email(account.email))
    except User.DoesNotExist:
        return create_google_user(account)
    return link_google_account(member, account)


def create_google_user(account: google.GoogleAccount) -> User:
    return User.objects.create_user(
        email=account.email,
        password=None,
        full_name=full_name_from(account),
        email_verified_at=timezone.now(),
        google_sub=account.sub,
        **avatar_from(account),
    )


def avatar_from(account: google.GoogleAccount) -> dict[str, object]:
    if not account.picture_url:
        return DEFAULT_GOOGLE_AVATAR
    return google_picture_or_default_avatar(account.picture_url)


def google_picture_or_default_avatar(picture_url: str) -> dict[str, object]:
    try:
        return {"avatar": google_pictures.checked_picture(picture_url)}
    except google_pictures.GooglePictureUnusableError as error:
        logger.warning("A new Google user starts with the default avatar: %s", error)
        return DEFAULT_GOOGLE_AVATAR


def full_name_from(account: google.GoogleAccount) -> str:
    email_name, _, _ = account.email.partition("@")
    return (account.name.strip() or email_name)[:FULL_NAME_MAX_LENGTH]


def link_google_account(member: User, account: google.GoogleAccount) -> User:
    if member.google_sub:
        raise GoogleAccountRefusedError(f"User {member.pk} is linked to another Google account.")
    if is_deactivated(member):
        raise GoogleAccountRefusedError(f"User {member.pk} is deactivated.")
    if is_unfinished_sign_up(member):
        finish_sign_up_with_google(member)
    member.google_sub = account.sub
    member.save(update_fields=["google_sub"])
    return member


def finish_sign_up_with_google(member: User) -> None:
    member.set_unusable_password()
    member.save(update_fields=["password"])
    activate(member)
