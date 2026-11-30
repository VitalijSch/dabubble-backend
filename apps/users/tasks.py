from datetime import timedelta
from urllib.parse import urlencode

from django.conf import settings
from django.core.mail import send_mail
from django.tasks import task
from django.template.loader import render_to_string
from django.utils import timezone

from .models import User
from .tokens import email_verification_token, uid_of

FRONTEND_VERIFY_EMAIL_PATH = "/verify-email"


@task()
def send_verification_email(user_id: int) -> None:
    user = User.objects.get(pk=user_id)
    send_mail(
        subject="Bestätige deine E-Mail-Adresse für DABubble",
        message=render_to_string(
            "email/verify_email.txt",
            {"user": user, "verify_url": verification_link(user), "valid_days": link_valid_days()},
        ),
        from_email=settings.DEFAULT_FROM_EMAIL,
        recipient_list=[user.email],
    )


def verification_link(user: User) -> str:
    query = urlencode({"uid": uid_of(user), "token": email_verification_token.make_token(user)})
    return f"{settings.FRONTEND_URL.rstrip('/')}{FRONTEND_VERIFY_EMAIL_PATH}?{query}"


def link_valid_days() -> int:
    return timedelta(seconds=settings.PASSWORD_RESET_TIMEOUT).days


@task()
def delete_expired_guests() -> None:
    oldest_allowed_join = timezone.now() - settings.GUEST_ACCOUNT_LIFETIME
    User.objects.guests_joined_before(oldest_allowed_join).delete()
