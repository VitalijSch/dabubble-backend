from http import HTTPStatus
from typing import TYPE_CHECKING

import pytest
from django.urls import reverse
from rest_framework.test import APIClient

from apps.users.models import User

from .factories import GoogleUserFactory, GuestFactory, UserFactory

if TYPE_CHECKING:
    from rest_framework.response import _MonkeyPatchedResponse as ApiAnswer

pytestmark = pytest.mark.django_db


def me_as(user: User) -> ApiAnswer:
    client = APIClient()
    client.force_authenticate(user=user)
    return client.get(reverse("users:me"))


def test_me_requires_login() -> None:
    response = APIClient().get(reverse("users:me"))
    assert response.status_code == HTTPStatus.FORBIDDEN


def test_me_returns_current_user() -> None:
    user = UserFactory.create(email="me@example.com", full_name="Ada Lovelace")

    response = me_as(user)

    assert response.status_code == HTTPStatus.OK
    assert response.json()["email"] == "me@example.com"
    assert response.json()["full_name"] == "Ada Lovelace"


def test_user_with_an_uploaded_avatar_has_a_blank_default_avatar() -> None:
    user = UserFactory.create(avatar="avatars/me.png", default_avatar="")

    response = me_as(user)

    assert response.json()["default_avatar"] == ""


def test_user_who_signed_up_with_a_password_has_a_password() -> None:
    response = me_as(UserFactory.create())

    assert response.json()["has_password"] is True


def test_user_who_signed_up_with_google_has_no_password() -> None:
    response = me_as(GoogleUserFactory.create())

    assert response.json()["has_password"] is False


def test_email_of_a_google_account_is_its_google_email() -> None:
    response = me_as(GoogleUserFactory.create(google_email="ada@gmail.com"))

    assert response.json()["email"] == "ada@gmail.com"


def test_guest_has_no_password() -> None:
    response = me_as(GuestFactory.create())

    assert response.json()["has_password"] is False


def test_avatar_of_a_google_profile_is_the_google_picture_address() -> None:
    picture_url = "https://lh3.googleusercontent.com/a/me=s96-c"
    user = GoogleUserFactory.create(google_picture_url=picture_url, default_avatar="")

    response = me_as(user)

    assert response.json()["avatar"] == picture_url
