from dataclasses import dataclass

from django.conf import settings
from django.contrib import auth
from django.core.files.uploadedfile import UploadedFile
from django.db import IntegrityError, transaction
from django.http import HttpRequest
from django.utils import timezone

from . import google
from .models import FULL_NAME_MAX_LENGTH, DefaultAvatar, User, normalized_email
from .tasks import delete_expired_guests, send_verification_email
from .tokens import InvalidVerificationLinkError, email_verification_token, user_with_uid


class PrivacyPolicyNotAcceptedError(Exception):
    pass


class EmailAlreadyTakenError(Exception):
    pass


class WrongCredentialsError(Exception):
    pass


class EmailNotVerifiedError(Exception):
    pass


class GoogleEmailNotVerifiedError(Exception):
    pass


class GoogleAccountRefusedError(Exception):
    pass


@dataclass(frozen=True)
class Credentials:
    email: str
    password: str


@dataclass(frozen=True)
class SignUp:
    full_name: str
    email: str
    password: str
    accept_privacy_policy: bool
    avatar: UploadedFile[bytes] | None = None
    default_avatar: str = ""


def create_account(sign_up: SignUp) -> User:
    if not sign_up.accept_privacy_policy:
        raise PrivacyPolicyNotAcceptedError
    with transaction.atomic():
        user = create_inactive_user(sign_up)
        transaction.on_commit(lambda: send_verification_email.enqueue(user.pk))
    return user


def create_inactive_user(sign_up: SignUp) -> User:
    try:
        with transaction.atomic():
            return User.objects.create_user(
                email=sign_up.email,
                password=sign_up.password,
                full_name=sign_up.full_name,
                is_active=False,
                privacy_policy_accepted_at=timezone.now(),
                privacy_policy_version=settings.PRIVACY_POLICY_VERSION,
                **avatar_fields(sign_up),
            )
    except IntegrityError as error:
        if User.objects.is_email_taken(sign_up.email):
            raise EmailAlreadyTakenError from error
        raise


def avatar_fields(sign_up: SignUp) -> dict[str, object]:
    if sign_up.avatar:
        return {"avatar": sign_up.avatar}
    return {"default_avatar": sign_up.default_avatar}


def verify_email(*, uid: str, token: str) -> User:
    user = user_with_uid(uid)
    if not is_unused_link_of(user, token):
        raise InvalidVerificationLinkError
    activate(user)
    return user


def is_unused_link_of(user: User, token: str) -> bool:
    return user.email_verified_at is None and email_verification_token.check_token(user, token)


def activate(user: User) -> None:
    user.is_active = True
    user.email_verified_at = timezone.now()
    user.save(update_fields=["is_active", "email_verified_at"])


def log_in(request: HttpRequest, credentials: Credentials) -> User:
    user = authenticated_user(request, credentials)
    auth.login(request, user)
    return user


def authenticated_user(request: HttpRequest, credentials: Credentials) -> User:
    user = auth.authenticate(
        request, email=normalized_email(credentials.email), password=credentials.password
    )
    if isinstance(user, User):
        return user
    if is_awaiting_verification(credentials):
        raise EmailNotVerifiedError
    raise WrongCredentialsError


def is_awaiting_verification(credentials: Credentials) -> bool:
    waiting = User.objects.awaiting_verification(credentials.email)
    return any(user.check_password(credentials.password) for user in waiting)


def log_in_as_guest(request: HttpRequest) -> User:
    current_user = auth.get_user(request)
    if isinstance(current_user, User) and current_user.is_guest:
        return current_user
    return start_guest_session(request)


def start_guest_session(request: HttpRequest) -> User:
    guest = User.objects.create_guest()
    auth.login(request, guest)
    request.session.set_expiry(guest.date_joined + settings.GUEST_ACCOUNT_LIFETIME)
    transaction.on_commit(delete_expired_guests.enqueue)
    return guest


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
        full_name=full_name_from(account),
        default_avatar=DefaultAvatar.AVATAR_0,
        email_verified_at=timezone.now(),
        google_sub=account.sub,
    )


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


def is_deactivated(member: User) -> bool:
    return not member.is_active and member.email_verified_at is not None


def is_unfinished_sign_up(member: User) -> bool:
    return not member.is_active and member.email_verified_at is None


def finish_sign_up_with_google(member: User) -> None:
    member.set_unusable_password()
    member.save(update_fields=["password"])
    activate(member)


def log_out(request: HttpRequest) -> None:
    auth.logout(request)
