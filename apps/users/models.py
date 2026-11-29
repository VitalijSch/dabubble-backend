import uuid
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


class DefaultAvatar(models.TextChoices):
    AVATAR_0 = "avatar_0", "Avatar 0"
    AVATAR_1 = "avatar_1", "Avatar 1"
    AVATAR_2 = "avatar_2", "Avatar 2"
    AVATAR_3 = "avatar_3", "Avatar 3"
    AVATAR_4 = "avatar_4", "Avatar 4"
    AVATAR_5 = "avatar_5", "Avatar 5"
    AVATAR_6 = "avatar_6", "Avatar 6"


def avatar_upload_to(_instance: User, filename: str) -> str:
    return f"avatars/{uuid.uuid4().hex}{PurePath(filename).suffix.lower()}"


class EmailUserManager(BaseUserManager["User"]):
    use_in_migrations = True

    def _create_email_user(self, email: str, password: str | None, **extra_fields: object) -> User:
        if not email:
            raise ValueError("Users must have an email address.")
        if not extra_fields.get("avatar"):
            extra_fields.setdefault("default_avatar", DefaultAvatar.AVATAR_0)
        user = self.model(email=self.normalize_email(email).lower(), **extra_fields)
        user.set_password(password)
        user.save(using=self._db)
        return user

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
    email = models.EmailField("email address", unique=True)
    full_name = models.CharField("full name", max_length=150)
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

    EMAIL_FIELD = "email"
    USERNAME_FIELD = "email"
    REQUIRED_FIELDS: ClassVar[list[str]] = ["full_name"]

    objects: ClassVar[EmailUserManager] = EmailUserManager()

    class Meta:
        verbose_name = gettext_lazy("user")
        verbose_name_plural = gettext_lazy("users")
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.CheckConstraint(
                condition=(models.Q(avatar="") & ~models.Q(default_avatar=""))
                | (~models.Q(avatar="") & models.Q(default_avatar="")),
                name="users_user_exactly_one_avatar",
                violation_error_message="Upload an avatar or choose a default one, not both.",
            ),
        ]

    def clean(self) -> None:
        super().clean()
        self.email = self.__class__.objects.normalize_email(self.email)
        if bool(self.avatar) == bool(self.default_avatar):
            raise ValidationError(
                {"default_avatar": "Upload an avatar or choose a default one, not both."}
            )

    def __str__(self) -> str:
        return self.email
