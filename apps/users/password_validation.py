from django.contrib.auth.password_validation import UserAttributeSimilarityValidator
from django.core.exceptions import ValidationError
from django.utils import translation

from .models import User

GERMAN_MESSAGES = {
    "email": "Das Passwort ist deiner E-Mail-Adresse zu ähnlich.",
    "full_name": "Das Passwort ist deinem Namen zu ähnlich.",
}


def is_german_active() -> bool:
    return (translation.get_language() or "").startswith("de")


class GermanUserAttributeSimilarityValidator(UserAttributeSimilarityValidator):
    def validate(self, password: str, user: User | None = None) -> None:
        if not is_german_active():
            super().validate(password, user)
            return
        for attribute in self.user_attributes:
            self.validate_in_german(attribute, password, user)

    def validate_in_german(self, attribute: str, password: str, user: User | None) -> None:
        one_attribute_validator = UserAttributeSimilarityValidator(
            (attribute,), self.max_similarity
        )
        german_message = GERMAN_MESSAGES.get(attribute)
        if german_message is None:
            one_attribute_validator.validate(password, user)
            return
        try:
            one_attribute_validator.validate(password, user)
        except ValidationError as error:
            raise ValidationError(german_message, code="password_too_similar") from error
