import pytest

from apps.users.tokens import email_verification_token, password_reset_token

from .factories import UserFactory

pytestmark = pytest.mark.django_db


def test_password_reset_token_does_not_verify_an_email() -> None:
    user = UserFactory.create(is_active=False, email_verified_at=None)

    assert not email_verification_token.check_token(user, password_reset_token.make_token(user))


def test_email_verification_token_does_not_reset_a_password() -> None:
    user = UserFactory.create()

    assert not password_reset_token.check_token(user, email_verification_token.make_token(user))
