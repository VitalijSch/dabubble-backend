from collections.abc import Mapping
from typing import ClassVar

from django.conf import settings
from django.contrib.auth import password_validation
from django.core.exceptions import ValidationError as DjangoValidationError
from django.core.files import File
from django.core.validators import FileExtensionValidator
from rest_framework import serializers
from rest_framework.fields import empty

from .models import (
    AVATAR_EXTENSIONS,
    EMAIL_MAX_LENGTH,
    FULL_NAME_MAX_LENGTH,
    DefaultAvatar,
    User,
    has_exactly_one_avatar,
    normalized_email,
)

EMAIL_TAKEN = "Diese E-Mail-Adresse wird bereits verwendet."
ONE_AVATAR_AT_A_TIME = (
    "Lade ein eigenes Profilbild hoch oder wähle einen Standard-Avatar, nicht beides."
)


def check_avatar_size(avatar: File[bytes]) -> None:
    max_size: int = settings.AVATAR_MAX_UPLOAD_SIZE
    if avatar.size is not None and avatar.size > max_size:
        raise serializers.ValidationError(
            f"Das Bild ist zu groß (max. {max_size // settings.BYTES_PER_MEGABYTE} MB)."
        )


AVATAR_RULES = (FileExtensionValidator(AVATAR_EXTENSIONS), check_avatar_size)


class PublicProfileSerializer(serializers.ModelSerializer[User]):
    __doc__ = "What other users see of a user: name and avatar."

    default_avatar = serializers.ChoiceField(
        choices=DefaultAvatar.choices, allow_blank=True, read_only=True
    )

    class Meta:
        model = User
        fields: tuple[str, ...] = ("id", "full_name", "avatar", "default_avatar")
        read_only_fields: tuple[str, ...] = fields
        extra_kwargs: ClassVar[dict[str, dict[str, str]]] = {
            "avatar": {
                "help_text": (
                    "Address of the profile picture: the uploaded avatar, or the Google profile "
                    "picture for accounts linked to Google. `null` when a `default_avatar` is "
                    "shown instead."
                )
            }
        }

    def to_representation(self, instance: User) -> dict[str, object]:
        shown: dict[str, object] = super().to_representation(instance)
        if instance.google_picture_url:
            shown["avatar"] = instance.google_picture_url
        return shown


class UserSerializer(PublicProfileSerializer):
    __doc__ = "The logged-in user's own account."

    email = serializers.EmailField(
        source="contact_email",
        read_only=True,
        help_text=(
            "The login email of an account with a password, or the Google email of a Google "
            "account. An email account and a Google account can have the same email."
        ),
    )
    pending_email = serializers.EmailField(
        read_only=True,
        help_text=(
            "New login email that waits for the user to open the link we sent to it. "
            "Empty when no change is waiting."
        ),
    )
    has_password = serializers.BooleanField(
        source="has_usable_password",
        read_only=True,
        help_text=(
            "`false` for guests and for Google accounts. Without a "
            "password they cannot confirm a change of their email or password."
        ),
    )

    class Meta(PublicProfileSerializer.Meta):
        fields = (
            "id",
            "email",
            "full_name",
            "avatar",
            "default_avatar",
            "date_joined",
            "is_guest",
            "has_password",
            "pending_email",
        )
        read_only_fields = ("id", "avatar", "default_avatar", "date_joined", "is_guest")


class SignUpDetailsSerializer(serializers.Serializer[dict[str, object]]):
    __doc__ = (
        "The first sign-up step: name, email, password and privacy policy. No avatar yet.\n"
        "\n"
        "Used on its own to check the first step before the user picks an avatar, and as the base "
        "of\n"
        "`SignUpSerializer`, so both steps follow exactly the same rules."
    )

    full_name = serializers.CharField(max_length=FULL_NAME_MAX_LENGTH)
    email = serializers.EmailField(max_length=EMAIL_MAX_LENGTH)
    password = serializers.CharField(
        write_only=True, trim_whitespace=False, style={"input_type": "password"}
    )
    accept_privacy_policy = serializers.BooleanField(
        write_only=True, help_text="Must be `true`: the user has read the privacy policy."
    )

    def validate_email(self, value: str) -> str:
        if User.objects.is_email_taken(value):
            raise serializers.ValidationError(EMAIL_TAKEN)
        return normalized_email(value)

    def validate_accept_privacy_policy(self, value: bool) -> bool:
        if value is not True:
            raise serializers.ValidationError(
                "Bitte bestätige, dass du die Datenschutzerklärung gelesen hast."
            )
        return value

    def validate_password(self, value: str) -> str:
        unsaved_user = User(
            email=self.text_sent_as("email"), full_name=self.text_sent_as("full_name")
        )
        try:
            password_validation.validate_password(value, user=unsaved_user)
        except DjangoValidationError as error:
            raise serializers.ValidationError(list(error.messages)) from error
        return value

    def text_sent_as(self, field_name: str) -> str:
        sent = self.initial_data.get(field_name)
        return sent if isinstance(sent, str) else ""


class SignUpSerializer(SignUpDetailsSerializer):
    __doc__ = "Sign-up data. Send `avatar` (an image file) or `default_avatar`, not both."

    avatar = serializers.ImageField(required=False, validators=AVATAR_RULES)
    default_avatar = serializers.ChoiceField(choices=DefaultAvatar.choices, required=False)

    def validate(self, attrs: dict[str, object]) -> dict[str, object]:
        if not has_exactly_one_avatar(attrs.get("avatar"), attrs.get("default_avatar")):
            raise serializers.ValidationError(
                {"avatar": "Lade ein eigenes Profilbild hoch oder wähle einen Standard-Avatar."}
            )
        return attrs


class EmailLinkSerializer(serializers.Serializer[dict[str, str]]):
    uid = serializers.CharField(max_length=64)
    token = serializers.CharField(max_length=128)


class VerifyEmailSerializer(EmailLinkSerializer):
    pass


class LoginSerializer(serializers.Serializer[dict[str, str]]):
    email = serializers.EmailField(max_length=EMAIL_MAX_LENGTH)
    password = serializers.CharField(
        write_only=True, trim_whitespace=False, style={"input_type": "password"}
    )


class PasswordResetRequestSerializer(serializers.Serializer[dict[str, str]]):
    email = serializers.EmailField(max_length=EMAIL_MAX_LENGTH)


class PasswordResetLinkSerializer(EmailLinkSerializer):
    pass


class PasswordResetSerializer(PasswordResetLinkSerializer):
    new_password = serializers.CharField(
        write_only=True, trim_whitespace=False, style={"input_type": "password"}
    )


class CheckedWhenSentCharField(serializers.CharField):
    def get_value(self, dictionary: Mapping[str, object]) -> object:
        sent = super().get_value(dictionary)
        if sent is empty and self.field_name in dictionary:
            return ""
        return sent


class ProfileChangeSerializer(serializers.Serializer[dict[str, object]]):
    __doc__ = (
        "Profile changes. Send only what changes. Send `avatar` (an image file, as multipart) "
        "or `default_avatar`, not both. The email changes through `me/email/`."
    )

    full_name = CheckedWhenSentCharField(max_length=FULL_NAME_MAX_LENGTH, required=False)
    avatar = serializers.ImageField(required=False, validators=AVATAR_RULES)
    default_avatar = serializers.ChoiceField(choices=DefaultAvatar.choices, required=False)

    def validate(self, attrs: dict[str, object]) -> dict[str, object]:
        if attrs.get("avatar") and attrs.get("default_avatar"):
            raise serializers.ValidationError({"avatar": ONE_AVATAR_AT_A_TIME})
        return attrs


class EmailChangeSerializer(serializers.Serializer[dict[str, str]]):
    __doc__ = "The new login email and the current password, which proves who asks."

    email = serializers.EmailField(max_length=EMAIL_MAX_LENGTH)
    password = serializers.CharField(
        write_only=True, trim_whitespace=False, style={"input_type": "password"}
    )


class EmailChangeConfirmSerializer(EmailLinkSerializer):
    pass
