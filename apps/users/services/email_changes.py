from dataclasses import dataclass

from django.db import IntegrityError, transaction
from django.utils import timezone

from apps.users.models import User, normalized_email
from apps.users.tasks import send_email_change_link, send_email_changed_email
from apps.users.tokens import UnusableLinkError, email_change_token, user_with_uid

from .accounts import EmailAlreadyTakenError
from .profiles import check_profile_is_editable


class WrongPasswordError(Exception):
    pass


class SameEmailError(Exception):
    pass


@dataclass(frozen=True)
class EmailChange:
    email: str
    password: str


def request_email_change(user: User, change: EmailChange) -> None:
    check_profile_is_editable(user)
    check_password(user, change.password)
    user.pending_email = available_new_email(user, change.email)
    user.save(update_fields=["pending_email"])
    transaction.on_commit(lambda: send_email_change_link.enqueue(user.pk))


def check_password(user: User, password: str) -> None:
    if not user.check_password(password):
        raise WrongPasswordError(f"Wrong password for user {user.pk}.")


def available_new_email(user: User, email: str) -> str:
    new_email = normalized_email(email)
    if new_email == user.email:
        raise SameEmailError
    if User.objects.is_email_taken(new_email):
        raise EmailAlreadyTakenError
    return new_email


def confirm_email_change(*, uid: str, token: str) -> None:
    user = user_with_uid(uid)
    if not email_change_token.check_token(user, token):
        raise UnusableLinkError
    old_email = user.contact_email
    move_to_pending_email(user)
    transaction.on_commit(lambda: send_email_changed_email.enqueue(user.pk, old_email))


def move_to_pending_email(user: User) -> None:
    if User.objects.is_email_taken(user.pending_email):
        raise EmailAlreadyTakenError
    user.email = user.pending_email
    user.pending_email = ""
    user.email_verified_at = timezone.now()
    save_new_email(user)


def save_new_email(user: User) -> None:
    try:
        with transaction.atomic():
            user.save(update_fields=["email", "pending_email", "email_verified_at"])
    except IntegrityError as error:
        raise EmailAlreadyTakenError from error
