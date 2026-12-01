from dataclasses import dataclass

from django.contrib.auth import password_validation
from django.core.exceptions import ValidationError
from django.db import transaction

from apps.users.models import User, normalized_email
from apps.users.selectors import user_for_password_reset_link
from apps.users.tasks import answer_password_reset_request, send_password_changed_email


class NewPasswordRefusedError(Exception):
    def __init__(self, reasons: list[str]) -> None:
        super().__init__(reasons)
        self.reasons = reasons


@dataclass(frozen=True)
class PasswordReset:
    uid: str
    token: str
    new_password: str


def request_password_reset(email: str) -> None:
    answer_password_reset_request.enqueue(normalized_email(email))


def reset_password(reset: PasswordReset) -> None:
    user = user_for_password_reset_link(uid=reset.uid, token=reset.token)
    check_new_password(reset.new_password, user)
    user.set_password(reset.new_password)
    user.save(update_fields=["password"])
    transaction.on_commit(lambda: send_password_changed_email.enqueue(user.pk))


def check_new_password(new_password: str, user: User) -> None:
    try:
        password_validation.validate_password(new_password, user=user)
    except ValidationError as error:
        raise NewPasswordRefusedError(list(error.messages)) from error
