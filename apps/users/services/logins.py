from dataclasses import dataclass

from django.conf import settings
from django.contrib import auth
from django.db import transaction
from django.http import HttpRequest

from apps.friends.services import befriend_demo_users
from apps.notifications.services import close_tabs_of_session
from apps.users.models import User, normalized_email
from apps.users.tasks import delete_expired_guests


class WrongCredentialsError(Exception):
    pass


class EmailNotVerifiedError(Exception):
    pass


@dataclass(frozen=True)
class Credentials:
    email: str
    password: str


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
    guest = create_guest_with_demo_friends()
    auth.login(request, guest)
    request.session.set_expiry(guest.date_joined + settings.GUEST_ACCOUNT_LIFETIME)
    transaction.on_commit(delete_expired_guests.enqueue)
    return guest


def log_out(request: HttpRequest) -> None:
    ended_session = request.session.session_key
    auth.logout(request)
    if ended_session is not None:
        transaction.on_commit(lambda: close_tabs_of_session(ended_session), robust=True)


def create_guest_with_demo_friends() -> User:
    with transaction.atomic():
        guest = User.objects.create_guest()
        befriend_demo_users(guest)
        return guest
