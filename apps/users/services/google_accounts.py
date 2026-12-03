from django.contrib import auth
from django.http import HttpRequest
from django.utils import timezone

from apps.users import google
from apps.users.models import FULL_NAME_MAX_LENGTH, DefaultAvatar, User, normalized_email

GOOGLE_PROFILE_FIELDS = [
    "full_name",
    "google_email",
    "google_picture_url",
    "default_avatar",
    "avatar",
]


class GoogleEmailNotVerifiedError(Exception):
    pass


class GoogleAccountRefusedError(Exception):
    pass


def log_in_with_google(request: HttpRequest) -> User:
    account = google.account_from_callback(request)
    user = find_or_create_google_user(account)
    take_profile_from_google(user, account)
    auth.login(request, user)
    return user


def find_or_create_google_user(account: google.GoogleAccount) -> User:
    if not account.is_email_verified:
        raise GoogleEmailNotVerifiedError
    user = user_with_google_sub(account)
    if not user.is_active:
        raise GoogleAccountRefusedError(f"User {user.pk} is deactivated.")
    return user


def user_with_google_sub(account: google.GoogleAccount) -> User:
    try:
        return User.objects.get(google_sub=account.sub)
    except User.DoesNotExist:
        return create_google_user(account)


def create_google_user(account: google.GoogleAccount) -> User:
    return User.objects.create_google_account(
        account.sub, email_verified_at=timezone.now(), **google_profile_of(account)
    )


def take_profile_from_google(user: User, account: google.GoogleAccount) -> None:
    stored_avatar = user.avatar.name
    for field, google_value in google_profile_of(account).items():
        setattr(user, field, google_value)
    user.save(update_fields=GOOGLE_PROFILE_FIELDS)
    if stored_avatar:
        user.avatar.storage.delete(stored_avatar)


def google_profile_of(account: google.GoogleAccount) -> dict[str, object]:
    return {
        "full_name": full_name_from(account),
        "google_email": normalized_email(account.email),
        "google_picture_url": account.picture_url,
        "default_avatar": default_avatar_next_to(account.picture_url),
        "avatar": "",
    }


def full_name_from(account: google.GoogleAccount) -> str:
    email_name, _, _ = account.email.partition("@")
    return (account.name.strip() or email_name)[:FULL_NAME_MAX_LENGTH]


def default_avatar_next_to(picture_url: str) -> str:
    if picture_url:
        return ""
    return DefaultAvatar.AVATAR_0
