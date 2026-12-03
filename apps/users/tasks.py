from django.conf import settings
from django.tasks import task
from django.utils import timezone

from . import emails
from .models import User
from .selectors import password_reset_recipients


@task()
def send_verification_email(user_id: int) -> None:
    user = User.objects.get(pk=user_id)
    emails.send(emails.verification_email(user), user)


@task()
def answer_password_reset_request(email: str) -> None:
    for user in password_reset_recipients(email):
        for reply in emails.replies_to_password_reset_request(user):
            emails.send(reply, user)


@task()
def send_password_changed_email(user_id: int) -> None:
    user = User.objects.get(pk=user_id)
    emails.send(emails.password_changed_email(), user)


@task()
def send_email_change_link(user_id: int) -> None:
    user = User.objects.get(pk=user_id)
    emails.send_to(user.pending_email, emails.email_change_link_email(user), user)


@task()
def send_email_changed_email(user_id: int, old_email: str) -> None:
    user = User.objects.get(pk=user_id)
    emails.send_to(old_email, emails.email_changed_email(), user)


@task()
def delete_expired_guests() -> None:
    oldest_allowed_join = timezone.now() - settings.GUEST_ACCOUNT_LIFETIME
    User.objects.guests_joined_before(oldest_allowed_join).delete()
