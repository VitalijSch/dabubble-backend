from http import HTTPStatus

import pytest
from django.urls import reverse
from rest_framework.test import APIClient

from .factories import UserFactory

pytestmark = pytest.mark.django_db


def test_me_requires_login() -> None:
    response = APIClient().get(reverse("users:me"))
    assert response.status_code == HTTPStatus.FORBIDDEN


def test_me_returns_current_user() -> None:
    user = UserFactory.create(email="me@example.com", full_name="Ada Lovelace")
    client = APIClient()
    client.force_authenticate(user=user)

    response = client.get(reverse("users:me"))

    assert response.status_code == HTTPStatus.OK
    assert response.json()["email"] == "me@example.com"
    assert response.json()["full_name"] == "Ada Lovelace"


def test_user_with_an_uploaded_avatar_has_a_blank_default_avatar() -> None:
    user = UserFactory.create(avatar="avatars/me.png", default_avatar="")
    client = APIClient()
    client.force_authenticate(user=user)

    response = client.get(reverse("users:me"))

    assert response.json()["default_avatar"] == ""
