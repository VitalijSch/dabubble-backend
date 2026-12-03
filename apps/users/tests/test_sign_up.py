from http import HTTPStatus

import pytest
from django.core import mail
from django.core.files.uploadedfile import SimpleUploadedFile
from django.utils import timezone
from pytest_django.fixtures import Settings
from rest_framework.throttling import ScopedRateThrottle

from apps.users.models import User, normalized_email
from apps.users.serializers import SignUpDetailsSerializer

from .factories import BOTH_ACCOUNTS, GoogleUserFactory, UserFactory
from .sign_up import STRONG_PASSWORD, SignUpRequests, png_bytes, png_file, sign_up_form

pytestmark = pytest.mark.django_db


def test_sign_up_answers_with_the_new_user(sign_up: SignUpRequests) -> None:
    response = sign_up(sign_up_form(), sent_as="json")

    assert response.status_code == HTTPStatus.CREATED, response.json()
    new_user = response.json()
    assert new_user["email"] == "ada@example.com"
    assert new_user["full_name"] == "Ada Lovelace"
    assert new_user["default_avatar"] == "avatar_3"
    assert new_user["avatar"] is None
    assert "password" not in new_user


def test_new_account_stays_inactive_until_the_email_is_verified(sign_up: SignUpRequests) -> None:
    sign_up(sign_up_form())

    user = User.objects.get(email="ada@example.com")
    assert not user.is_active
    assert user.email_verified_at is None


def test_password_is_stored_only_as_a_hash(sign_up: SignUpRequests) -> None:
    sign_up(sign_up_form())

    user = User.objects.get(email="ada@example.com")
    assert user.password != STRONG_PASSWORD
    assert user.check_password(STRONG_PASSWORD)


def test_uploaded_avatar_is_stored_under_a_random_name(sign_up: SignUpRequests) -> None:
    response = sign_up(sign_up_form(default_avatar=None, avatar=png_file("me.png")))

    assert response.status_code == HTTPStatus.CREATED, response.json()
    user = User.objects.get(email="ada@example.com")
    stored_name = str(user.avatar.name)
    assert stored_name.startswith("avatars/")
    assert stored_name.endswith(".png")
    assert "me" not in stored_name
    assert user.default_avatar == ""
    assert response.json()["avatar"].endswith(".png")


def test_sign_up_sends_a_verification_email(sign_up: SignUpRequests, settings: Settings) -> None:
    settings.FRONTEND_URL = "https://app.example.com"

    sign_up(sign_up_form())

    assert len(mail.outbox) == 1
    assert mail.outbox[0].to == ["ada@example.com"]
    assert mail.outbox[0].subject == "Bestätige deine E-Mail-Adresse für DABubble"
    body = str(mail.outbox[0].body)
    assert body.startswith("Hallo Ada Lovelace,")
    assert "https://app.example.com/verify-email?uid=" in body
    assert "Der Link ist 3 Tage gültig." in body


def test_email_is_stored_in_lower_case(sign_up: SignUpRequests) -> None:
    response = sign_up(sign_up_form(email="Ada@Example.COM"))

    assert response.status_code == HTTPStatus.CREATED
    assert User.objects.filter(email="ada@example.com").exists()


@pytest.mark.parametrize("missing", ["full_name", "email", "password"])
def test_every_text_field_is_required(sign_up: SignUpRequests, missing: str) -> None:
    response = sign_up(sign_up_form(**{missing: None}))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json()[missing] == ["Dieses Feld ist zwingend erforderlich."]
    assert not User.objects.exists()
    assert mail.outbox == []


def test_an_avatar_is_required(sign_up: SignUpRequests) -> None:
    response = sign_up(sign_up_form(default_avatar=None))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "avatar" in response.json()
    assert not User.objects.exists()


def test_two_avatars_are_rejected(sign_up: SignUpRequests) -> None:
    response = sign_up(sign_up_form(avatar=png_file()))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "avatar" in response.json()


def test_blank_full_name_is_rejected(sign_up: SignUpRequests) -> None:
    response = sign_up(sign_up_form(full_name="   "))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "full_name" in response.json()


def test_unknown_default_avatar_is_rejected(sign_up: SignUpRequests) -> None:
    response = sign_up(sign_up_form(default_avatar="nope"))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "default_avatar" in response.json()


def test_file_that_is_not_an_image_is_rejected(sign_up: SignUpRequests) -> None:
    not_an_image = SimpleUploadedFile("me.png", b"not an image", content_type="image/png")

    response = sign_up(sign_up_form(default_avatar=None, avatar=not_an_image))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "avatar" in response.json()


def test_avatar_of_exactly_the_maximum_size_is_accepted(
    sign_up: SignUpRequests, settings: Settings
) -> None:
    settings.AVATAR_MAX_UPLOAD_SIZE = len(png_bytes())

    response = sign_up(sign_up_form(default_avatar=None, avatar=png_file()))

    assert response.status_code == HTTPStatus.CREATED, response.json()


def test_avatar_one_byte_over_the_maximum_is_rejected(
    sign_up: SignUpRequests, settings: Settings
) -> None:
    settings.AVATAR_MAX_UPLOAD_SIZE = len(png_bytes()) - 1

    response = sign_up(sign_up_form(default_avatar=None, avatar=png_file()))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "avatar" in response.json()


def test_taken_email_is_rejected_whatever_its_case(sign_up: SignUpRequests) -> None:
    UserFactory.create(email="ada@example.com")

    response = sign_up(sign_up_form(email="ADA@example.com"))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "email" in response.json()
    assert User.objects.count() == 1


def test_email_of_a_google_account_can_still_sign_up(sign_up: SignUpRequests) -> None:
    GoogleUserFactory.create(google_email="ada@example.com")

    response = sign_up(sign_up_form(email="ada@example.com"))

    assert response.status_code == HTTPStatus.CREATED
    assert User.objects.count() == BOTH_ACCOUNTS


def test_email_taken_while_signing_up_is_reported_like_a_taken_email(
    sign_up: SignUpRequests, monkeypatch: pytest.MonkeyPatch
) -> None:
    UserFactory.create(email="ada@example.com")
    monkeypatch.setattr(
        SignUpDetailsSerializer,
        "validate_email",
        lambda _serializer, email: normalized_email(email),
    )

    response = sign_up(sign_up_form())

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json() == {"email": ["Diese E-Mail-Adresse wird bereits verwendet."]}


def test_weak_password_is_rejected(sign_up: SignUpRequests) -> None:
    response = sign_up(sign_up_form(password="12345678"))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "password" in response.json()


def test_password_error_is_reported_together_with_other_errors(sign_up: SignUpRequests) -> None:
    UserFactory.create(email="ada@example.com")

    response = sign_up(sign_up_form(password="12345678"))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert {"email", "password"} <= response.json().keys()


def test_password_similar_to_the_name_is_rejected(sign_up: SignUpRequests) -> None:
    response = sign_up(sign_up_form(full_name="Lovelace Augusta", password="lovelaceaugusta"))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "password" in response.json()


@pytest.mark.parametrize("sent_as", ["json", "multipart"])
@pytest.mark.parametrize("accepted", [None, False], ids=["missing", "false"])
def test_privacy_policy_must_be_accepted(
    sign_up: SignUpRequests, sent_as: str, *, accepted: bool | None
) -> None:
    response = sign_up(sign_up_form(accept_privacy_policy=accepted), sent_as=sent_as)

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "accept_privacy_policy" in response.json()
    assert not User.objects.exists()
    assert mail.outbox == []


def test_privacy_policy_error_is_explained_in_german(sign_up: SignUpRequests) -> None:
    response = sign_up(sign_up_form(accept_privacy_policy=False))

    assert response.json()["accept_privacy_policy"] == [
        "Bitte bestätige, dass du die Datenschutzerklärung gelesen hast."
    ]


def test_privacy_policy_acceptance_is_recorded_with_its_version(
    sign_up: SignUpRequests, settings: Settings
) -> None:
    settings.PRIVACY_POLICY_VERSION = "2026-11-27"
    before = timezone.now()

    response = sign_up(sign_up_form())

    assert response.status_code == HTTPStatus.CREATED, response.json()
    assert "accept_privacy_policy" not in response.json()
    user = User.objects.get(email="ada@example.com")
    assert user.privacy_policy_version == "2026-11-27"
    assert user.privacy_policy_accepted_at is not None
    assert before <= user.privacy_policy_accepted_at <= timezone.now()


def test_sign_up_is_rate_limited(sign_up: SignUpRequests, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ScopedRateThrottle, "THROTTLE_RATES", {"sign_up": "1/hour"})

    statuses = [sign_up(sign_up_form(email=f"ada{n}@example.com")).status_code for n in range(2)]

    assert statuses == [HTTPStatus.CREATED, HTTPStatus.TOO_MANY_REQUESTS]
