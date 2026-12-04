import uuid
from datetime import datetime
from pathlib import PurePath
from typing import ClassVar

from django.contrib.auth.base_user import AbstractBaseUser, BaseUserManager
from django.contrib.auth.models import PermissionsMixin
from django.core.exceptions import ValidationError
from django.core.validators import FileExtensionValidator
from django.db import models
from django.utils import timezone
from django.utils.translation import gettext_lazy

AVATAR_EXTENSIONS = ["jpg", "jpeg", "png", "webp"]
FULL_NAME_MAX_LENGTH = 150
EMAIL_MAX_LENGTH = 254
GOOGLE_SUB_MAX_LENGTH = 255
GOOGLE_PICTURE_URL_MAX_LENGTH = 2048
ONE_AVATAR_REQUIRED = "Upload an avatar or choose a default one, not both."
ONE_WAY_TO_LOG_IN = "An account logs in either by email or by Google, not both."
GUEST_NAME = "Gast"
GUEST_EMAIL_DOMAIN = "guest.invalid"


class DefaultAvatar(models.TextChoices):
    AVATAR_0 = "avatar_0", "Avatar 0"
    AVATAR_1 = "avatar_1", "Avatar 1"
    AVATAR_2 = "avatar_2", "Avatar 2"
    AVATAR_3 = "avatar_3", "Avatar 3"
    AVATAR_4 = "avatar_4", "Avatar 4"
    AVATAR_5 = "avatar_5", "Avatar 5"
    AVATAR_6 = "avatar_6", "Avatar 6"


def normalized_email(email: str) -> str:
    return BaseUserManager.normalize_email(email.strip()).lower()


def has_exactly_one_avatar(*avatars: object) -> bool:
    return sum(bool(avatar) for avatar in avatars) == 1


def avatar_upload_to(_instance: User, filename: str) -> str:
    return f"avatars/{uuid.uuid4().hex}{PurePath(filename).suffix.lower()}"


class EmailUserManager(BaseUserManager["User"]):
    use_in_migrations = True

    def _create_email_user(self, email: str, password: str | None, **extra_fields: object) -> User:
        if not email:
            raise ValueError("Users must have an email address.")
        if not extra_fields.get("avatar"):
            extra_fields.setdefault("default_avatar", DefaultAvatar.AVATAR_0)
        user = self.model(email=normalized_email(email), **extra_fields)
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_google_account(self, google_sub: str, **profile: object) -> User:
        user = self.model(google_sub=google_sub, **profile)
        user.set_unusable_password()
        user.save(using=self._db)
        return user

    def is_email_taken(self, email: str) -> bool:
        return self.filter(email__iexact=normalized_email(email)).exists()

    def with_contact_email(self, email: str) -> models.QuerySet[User]:
        contact_email = normalized_email(email)
        return self.filter(models.Q(email=contact_email) | models.Q(google_email=contact_email))

    def awaiting_verification(self, email: str) -> models.QuerySet[User]:
        return self.filter(
            email=normalized_email(email), is_active=False, email_verified_at__isnull=True
        )

    def create_guest(self) -> User:
        return self.create_user(
            email=f"guest-{uuid.uuid4().hex}@{GUEST_EMAIL_DOMAIN}",
            full_name=GUEST_NAME,
            default_avatar=DefaultAvatar.AVATAR_0,
            is_guest=True,
        )

    def guests_joined_before(self, moment: datetime) -> models.QuerySet[User]:
        return self.filter(is_guest=True, date_joined__lt=moment)

    def create_user(self, email: str, password: str | None = None, **extra_fields: object) -> User:
        extra_fields.setdefault("is_staff", False)
        extra_fields.setdefault("is_superuser", False)
        return self._create_email_user(email, password, **extra_fields)

    def create_superuser(
        self, email: str, password: str | None = None, **extra_fields: object
    ) -> User:
        extra_fields.setdefault("is_staff", True)
        extra_fields.setdefault("is_superuser", True)
        if extra_fields.get("is_staff") is not True:
            raise ValueError("Superuser must have is_staff=True.")
        if extra_fields.get("is_superuser") is not True:
            raise ValueError("Superuser must have is_superuser=True.")
        return self._create_email_user(email, password, **extra_fields)


class User(AbstractBaseUser, PermissionsMixin):
    email = models.EmailField(
        "email address",
        max_length=EMAIL_MAX_LENGTH,
        unique=True,
        null=True,
        blank=True,
        help_text="Login email of an account with a password, empty for Google accounts.",
    )
    pending_email = models.EmailField(
        "pending email address",
        max_length=EMAIL_MAX_LENGTH,
        blank=True,
        help_text="New login email waiting for its confirmation link, empty when none.",
    )
    full_name = models.CharField("full name", max_length=FULL_NAME_MAX_LENGTH)
    avatar = models.ImageField(
        upload_to=avatar_upload_to,
        blank=True,
        validators=[FileExtensionValidator(AVATAR_EXTENSIONS)],
    )
    default_avatar = models.CharField(max_length=20, choices=DefaultAvatar.choices, blank=True)
    email_verified_at = models.DateTimeField("email verified at", null=True, blank=True)
    privacy_policy_accepted_at = models.DateTimeField(
        "privacy policy accepted at", null=True, blank=True
    )
    privacy_policy_version = models.CharField("privacy policy version", max_length=32, blank=True)
    is_staff = models.BooleanField(
        gettext_lazy("staff status"),
        default=False,
        help_text=gettext_lazy("Designates whether the user can log into this admin site."),
    )
    is_active = models.BooleanField(
        gettext_lazy("active"),
        default=True,
        help_text=gettext_lazy(
            "Designates whether this user should be treated as active. "
            "Unselect this instead of deleting accounts."
        ),
    )
    date_joined = models.DateTimeField(gettext_lazy("date joined"), default=timezone.now)
    is_guest = models.BooleanField(
        "guest",
        default=False,
        help_text="Temporary account from the guest login, deleted after GUEST_ACCOUNT_LIFETIME.",
    )
    is_demo = models.BooleanField(
        "demo user",
        default=False,
        help_text="Made-up person every new guest is friends with. Nobody can log in as one.",
    )
    google_sub = models.CharField(
        "Google account ID",
        max_length=GOOGLE_SUB_MAX_LENGTH,
        blank=True,
        help_text='Google\'s stable ID ("sub") of a Google account, empty for email accounts.',
    )
    google_email = models.EmailField(
        "Google email address",
        max_length=EMAIL_MAX_LENGTH,
        blank=True,
        help_text="Email of a Google account, refreshed on every Google login.",
    )
    google_picture_url = models.URLField(
        "Google profile picture",
        max_length=GOOGLE_PICTURE_URL_MAX_LENGTH,
        blank=True,
        help_text="Address of the Google profile picture, refreshed on every Google login.",
    )

    EMAIL_FIELD = "email"
    USERNAME_FIELD = "email"
    REQUIRED_FIELDS: ClassVar[list[str]] = ["full_name"]

    objects: ClassVar[EmailUserManager] = EmailUserManager()

    class Meta:
        verbose_name = gettext_lazy("user")
        verbose_name_plural = gettext_lazy("users")
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.CheckConstraint(
                condition=(
                    ~models.Q(avatar="")
                    & models.Q(default_avatar="")
                    & models.Q(google_picture_url="")
                )
                | (
                    models.Q(avatar="")
                    & ~models.Q(default_avatar="")
                    & models.Q(google_picture_url="")
                )
                | (
                    models.Q(avatar="")
                    & models.Q(default_avatar="")
                    & ~models.Q(google_picture_url="")
                ),
                name="users_user_exactly_one_avatar",
                violation_error_message=ONE_AVATAR_REQUIRED,
            ),
            models.CheckConstraint(
                condition=(
                    models.Q(email__isnull=False)
                    & models.Q(google_sub="")
                    & models.Q(google_email="")
                )
                | (
                    models.Q(email__isnull=True)
                    & ~models.Q(google_sub="")
                    & ~models.Q(google_email="")
                ),
                name="users_user_one_way_to_log_in",
                violation_error_message=ONE_WAY_TO_LOG_IN,
            ),
            models.UniqueConstraint(
                fields=["google_sub"],
                condition=~models.Q(google_sub=""),
                name="users_user_unique_google_sub",
            ),
        ]

    def clean(self) -> None:
        super().clean()
        self.email = normalized_email(self.email) if self.email else None
        if not has_exactly_one_avatar(self.avatar, self.default_avatar, self.google_picture_url):
            raise ValidationError({"default_avatar": ONE_AVATAR_REQUIRED})

    def __str__(self) -> str:
        return self.contact_email

    @property
    def contact_email(self) -> str:
        return self.email or self.google_email
