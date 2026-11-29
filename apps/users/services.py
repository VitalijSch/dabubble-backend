from dataclasses import dataclass

from django.conf import settings
from django.core.files.uploadedfile import UploadedFile
from django.db import transaction
from django.utils import timezone
from django.utils.encoding import force_str
from django.utils.http import urlsafe_base64_decode

from .models import User
from .tasks import send_verification_email
from .tokens import email_verification_token


@dataclass(frozen=True)
class SignUp:
    full_name: str
    email: str
    password: str
    accept_privacy_policy: bool
    avatar: UploadedFile[bytes] | None = None
    default_avatar: str = ""


def register_user(sign_up: SignUp) -> User:
    if sign_up.accept_privacy_policy is not True:
        raise ValueError("The privacy policy must be accepted to register.")
    extra: dict[str, object] = (
        {"avatar": sign_up.avatar} if sign_up.avatar else {"default_avatar": sign_up.default_avatar}
    )
    with transaction.atomic():
        user = User.objects.create_user(
            email=sign_up.email,
            password=sign_up.password,
            full_name=sign_up.full_name,
            is_active=False,
            privacy_policy_accepted_at=timezone.now(),
            privacy_policy_version=settings.PRIVACY_POLICY_VERSION,
            **extra,
        )
        transaction.on_commit(lambda: send_verification_email.enqueue(user.pk))
    return user


def verify_email(*, uid: str, token: str) -> User | None:
    try:
        user = User.objects.get(pk=int(force_str(urlsafe_base64_decode(uid))))
    except ValueError, OverflowError, User.DoesNotExist:
        return None
    if user.email_verified_at is not None or not email_verification_token.check_token(user, token):
        return None

    user.is_active = True
    user.email_verified_at = timezone.now()
    user.save(update_fields=["is_active", "email_verified_at"])
    return user
