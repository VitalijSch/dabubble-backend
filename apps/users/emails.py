from dataclasses import dataclass, field
from datetime import timedelta

from django.conf import settings
from django.core.mail import send_mail
from django.template.loader import render_to_string

from apps.core.frontend import frontend_link, frontend_page

from .models import User
from .selectors import is_deactivated, is_unfinished_sign_up
from .tokens import email_change_token, email_verification_token, password_reset_token, uid_of

FRONTEND_VERIFY_EMAIL_PATH = "/verify-email"
FRONTEND_RESET_LINK_PATH = "/reset-password"
FRONTEND_EMAIL_CHANGE_PATH = "/confirm-email-change"
FRONTEND_ACCOUNT_RECOVERY_PATH = "/forgot-password"
FRONTEND_LOGIN_PATH = "/login"


@dataclass(frozen=True)
class Email:
    subject: str
    template: str
    context: dict[str, object] = field(default_factory=dict)


def send(email: Email, user: User) -> None:
    send_to(user.contact_email, email, user)


def send_to(address: str, email: Email, user: User) -> None:
    send_mail(
        subject=email.subject,
        message=render_to_string(email.template, {"user": user} | email.context),
        from_email=settings.DEFAULT_FROM_EMAIL,
        recipient_list=[address],
    )


def replies_to_password_reset_request(user: User) -> list[Email]:
    if user.is_guest or is_deactivated(user):
        return []
    if is_unfinished_sign_up(user):
        return [verification_email(user)]
    if user.has_usable_password():
        return [password_reset_email(user)]
    if user.google_sub:
        return [google_sign_in_hint_email()]
    return []


def verification_email(user: User) -> Email:
    query = {"uid": uid_of(user), "token": email_verification_token.make_token(user)}
    return Email(
        subject="Bestätige deine E-Mail-Adresse für DABubble",
        template="email/verify_email.txt",
        context={
            "verify_url": frontend_link(FRONTEND_VERIFY_EMAIL_PATH, query),
            "valid_days": settings.EMAIL_VERIFICATION_LINK_LIFETIME.days,
        },
    )


def password_reset_email(user: User) -> Email:
    query = {"uid": uid_of(user), "token": password_reset_token.make_token(user)}
    return Email(
        subject="Setze dein DABubble-Passwort zurück",
        template="email/reset_password.txt",
        context={
            "reset_url": frontend_link(FRONTEND_RESET_LINK_PATH, query),
            "valid_hours": settings.PASSWORD_RESET_LINK_LIFETIME // timedelta(hours=1),
        },
    )


def google_sign_in_hint_email() -> Email:
    return Email(
        subject="Du meldest dich bei DABubble mit Google an",
        template="email/sign_in_with_google.txt",
        context={"login_url": frontend_page(FRONTEND_LOGIN_PATH)},
    )


def password_changed_email() -> Email:
    return Email(
        subject="Dein DABubble-Passwort wurde geändert",
        template="email/password_changed.txt",
        context={"forgot_password_url": frontend_page(FRONTEND_ACCOUNT_RECOVERY_PATH)},
    )


def email_change_link_email(user: User) -> Email:
    query = {"uid": uid_of(user), "token": email_change_token.make_token(user)}
    return Email(
        subject="Bestätige deine neue E-Mail-Adresse für DABubble",
        template="email/confirm_email_change.txt",
        context={
            "confirm_url": frontend_link(FRONTEND_EMAIL_CHANGE_PATH, query),
            "valid_hours": settings.EMAIL_CHANGE_LINK_LIFETIME // timedelta(hours=1),
        },
    )


def email_changed_email() -> Email:
    return Email(
        subject="Deine DABubble-E-Mail-Adresse wurde geändert",
        template="email/email_changed.txt",
    )
