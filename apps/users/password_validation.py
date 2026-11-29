from django.contrib.auth.password_validation import UserAttributeSimilarityValidator
from django.core.exceptions import ValidationError
from django.utils import translation

from .models import User

GERMAN_MESSAGES = {
    "email": "Das Passwort ist deiner E-Mail-Adresse zu ähnlich.",
    "full_name": "Das Passwort ist deinem Namen zu ähnlich.",
}


class GermanUserAttributeSimilarityValidator(UserAttributeSimilarityValidator):
    def validate(self, password: str, user: User | None = None) -> None:
        if not (translation.get_language() or "").startswith("de"):
            super().validate(password, user)
            return
        for attribute in self.user_attributes:
            single = UserAttributeSimilarityValidator((attribute,), self.max_similarity)
            try:
                single.validate(password, user)
            except ValidationError as error:
                if attribute not in GERMAN_MESSAGES:
                    raise
                raise ValidationError(
                    GERMAN_MESSAGES[attribute], code="password_too_similar"
                ) from error
