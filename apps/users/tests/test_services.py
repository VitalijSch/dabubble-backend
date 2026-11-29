import pytest

from apps.users.services import (
    EmailAlreadyTakenError,
    PrivacyPolicyNotAcceptedError,
    SignUp,
    create_account,
    verify_email,
)
from apps.users.tokens import InvalidVerificationLinkError

from .factories import UserFactory
from .sign_up import STRONG_PASSWORD

pytestmark = pytest.mark.django_db


def ada_signing_up(*, accept_privacy_policy: bool) -> SignUp:
    return SignUp(
        full_name="Ada Lovelace",
        email="ada@example.com",
        password=STRONG_PASSWORD,
        accept_privacy_policy=accept_privacy_policy,
        default_avatar="avatar_1",
    )


def test_creating_an_account_without_accepting_the_privacy_policy_is_refused() -> None:
    with pytest.raises(PrivacyPolicyNotAcceptedError):
        create_account(ada_signing_up(accept_privacy_policy=False))


def test_creating_an_account_with_a_taken_email_says_the_email_is_taken() -> None:
    UserFactory.create(email="ada@example.com")

    with pytest.raises(EmailAlreadyTakenError):
        create_account(ada_signing_up(accept_privacy_policy=True))


def test_verifying_with_a_broken_uid_says_the_link_is_invalid() -> None:
    with pytest.raises(InvalidVerificationLinkError):
        verify_email(uid="not-base64!", token="wrong-token")
