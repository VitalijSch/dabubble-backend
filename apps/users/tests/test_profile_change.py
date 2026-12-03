from http import HTTPStatus

import pytest
from django.core.files.storage import default_storage
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from pytest_django.fixtures import Settings
from rest_framework.test import APIClient

from apps.users.models import FULL_NAME_MAX_LENGTH, DefaultAvatar

from .factories import GoogleUserFactory, GuestFactory, UserFactory
from .log_in import ADA_EMAIL, CSRF_CHECK_FAILED, browser_with_csrf_cookie, log_in, login_form
from .profile import (
    PROFILE_NOT_EDITABLE,
    ProfileRequests,
    logged_in_as,
    saved_version_of,
    stored_avatar_named,
)
from .sign_up import png_bytes, png_file

pytestmark = pytest.mark.django_db


def test_new_name_is_saved_and_shown(profile: ProfileRequests) -> None:
    ada = UserFactory.create(full_name="Ada Byron")

    response = profile.change(logged_in_as(ada), {"full_name": "Ada Lovelace"})

    assert response.status_code == HTTPStatus.OK, response.json()
    assert response.json()["full_name"] == "Ada Lovelace"
    assert saved_version_of(ada).full_name == "Ada Lovelace"


def test_new_name_is_saved_without_surrounding_spaces(profile: ProfileRequests) -> None:
    ada = UserFactory.create()

    profile.change(logged_in_as(ada), {"full_name": "  Ada Lovelace  "})

    assert saved_version_of(ada).full_name == "Ada Lovelace"


def test_profile_can_be_changed_with_json(profile: ProfileRequests) -> None:
    ada = UserFactory.create()

    response = profile.change(
        logged_in_as(ada), {"default_avatar": DefaultAvatar.AVATAR_5}, sent_as="json"
    )

    assert response.status_code == HTTPStatus.OK, response.json()
    assert saved_version_of(ada).default_avatar == DefaultAvatar.AVATAR_5


@pytest.mark.parametrize("blank_name", ["", "   "])
def test_name_cannot_be_blank(profile: ProfileRequests, blank_name: str) -> None:
    ada = UserFactory.create(full_name="Ada Lovelace")

    response = profile.change(logged_in_as(ada), {"full_name": blank_name})

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "full_name" in response.json()
    assert saved_version_of(ada).full_name == "Ada Lovelace"


def test_name_of_the_longest_allowed_length_is_saved(profile: ProfileRequests) -> None:
    longest_name = "A" * FULL_NAME_MAX_LENGTH

    response = profile.change(logged_in_as(UserFactory.create()), {"full_name": longest_name})

    assert response.status_code == HTTPStatus.OK


def test_name_longer_than_allowed_is_refused(profile: ProfileRequests) -> None:
    too_long_name = "A" * (FULL_NAME_MAX_LENGTH + 1)

    response = profile.change(logged_in_as(UserFactory.create()), {"full_name": too_long_name})

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "full_name" in response.json()


def test_changing_only_the_name_keeps_the_avatar(profile: ProfileRequests) -> None:
    stored_name = stored_avatar_named("avatars/ada.png")
    ada = UserFactory.create(avatar=stored_name, default_avatar="")

    profile.change(logged_in_as(ada), {"full_name": "Ada Lovelace"})

    assert saved_version_of(ada).avatar.name == stored_name
    assert default_storage.exists(stored_name)


def test_uploaded_avatar_replaces_the_default_avatar(profile: ProfileRequests) -> None:
    ada = UserFactory.create(default_avatar=DefaultAvatar.AVATAR_1)

    response = profile.change(logged_in_as(ada), {"avatar": png_file("me.png")})

    assert response.status_code == HTTPStatus.OK, response.json()
    assert response.json()["avatar"].endswith(".png")
    assert response.json()["default_avatar"] == ""
    saved_ada = saved_version_of(ada)
    assert str(saved_ada.avatar.name).startswith("avatars/")
    assert "me" not in str(saved_ada.avatar.name)
    assert saved_ada.default_avatar == ""


def test_chosen_default_avatar_replaces_the_uploaded_avatar(profile: ProfileRequests) -> None:
    ada = UserFactory.create(avatar=stored_avatar_named("avatars/ada.png"), default_avatar="")

    response = profile.change(logged_in_as(ada), {"default_avatar": DefaultAvatar.AVATAR_4})

    assert response.status_code == HTTPStatus.OK, response.json()
    assert response.json()["avatar"] is None
    assert response.json()["default_avatar"] == DefaultAvatar.AVATAR_4


def test_replaced_uploaded_avatar_is_deleted_from_storage(profile: ProfileRequests) -> None:
    stored_name = stored_avatar_named("avatars/ada.png")
    ada = UserFactory.create(avatar=stored_name, default_avatar="")

    profile.change(logged_in_as(ada), {"avatar": png_file()})

    assert not default_storage.exists(stored_name)


def test_uploaded_avatar_is_deleted_when_a_default_avatar_is_chosen(
    profile: ProfileRequests,
) -> None:
    stored_name = stored_avatar_named("avatars/ada.png")
    ada = UserFactory.create(avatar=stored_name, default_avatar="")

    profile.change(logged_in_as(ada), {"default_avatar": DefaultAvatar.AVATAR_2})

    assert not default_storage.exists(stored_name)


def test_avatar_and_default_avatar_cannot_be_sent_together(profile: ProfileRequests) -> None:
    ada = UserFactory.create(default_avatar=DefaultAvatar.AVATAR_1)

    response = profile.change(
        logged_in_as(ada), {"avatar": png_file(), "default_avatar": DefaultAvatar.AVATAR_2}
    )

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "avatar" in response.json()
    assert saved_version_of(ada).default_avatar == DefaultAvatar.AVATAR_1


def test_unknown_default_avatar_is_refused(profile: ProfileRequests) -> None:
    response = profile.change(logged_in_as(UserFactory.create()), {"default_avatar": "avatar_99"})

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "default_avatar" in response.json()


def test_file_that_is_not_an_image_is_refused(profile: ProfileRequests) -> None:
    not_an_image = SimpleUploadedFile("me.png", b"not an image", content_type="image/png")

    response = profile.change(logged_in_as(UserFactory.create()), {"avatar": not_an_image})

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "avatar" in response.json()


def test_image_with_an_unsupported_extension_is_refused(profile: ProfileRequests) -> None:
    gif_named_image = SimpleUploadedFile("me.gif", png_bytes(), content_type="image/gif")

    response = profile.change(logged_in_as(UserFactory.create()), {"avatar": gif_named_image})

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "avatar" in response.json()


def test_avatar_of_the_largest_allowed_size_is_saved(
    profile: ProfileRequests, settings: Settings
) -> None:
    settings.AVATAR_MAX_UPLOAD_SIZE = len(png_bytes())

    response = profile.change(logged_in_as(UserFactory.create()), {"avatar": png_file()})

    assert response.status_code == HTTPStatus.OK


def test_avatar_one_byte_over_the_largest_allowed_size_is_refused(
    profile: ProfileRequests, settings: Settings
) -> None:
    settings.AVATAR_MAX_UPLOAD_SIZE = len(png_bytes()) - 1

    response = profile.change(logged_in_as(UserFactory.create()), {"avatar": png_file()})

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert "avatar" in response.json()


def test_email_sent_with_the_profile_is_not_changed(profile: ProfileRequests) -> None:
    ada = UserFactory.create(email=ADA_EMAIL)

    profile.change(logged_in_as(ada), {"full_name": "Ada", "email": "someone@example.com"})

    assert saved_version_of(ada).email == ADA_EMAIL


def test_guest_cannot_change_the_profile(profile: ProfileRequests) -> None:
    guest = GuestFactory.create()

    response = profile.change(logged_in_as(guest), {"full_name": "Ada Lovelace"})

    assert response.status_code == HTTPStatus.FORBIDDEN
    assert response.json() == {"detail": PROFILE_NOT_EDITABLE}
    assert saved_version_of(guest).full_name == guest.full_name


def test_google_account_cannot_change_the_profile(profile: ProfileRequests) -> None:
    google_user = GoogleUserFactory.create()

    response = profile.change(logged_in_as(google_user), {"full_name": "Ada Lovelace"})

    assert response.status_code == HTTPStatus.FORBIDDEN
    assert response.json() == {"detail": PROFILE_NOT_EDITABLE}


def test_changing_the_profile_needs_a_login(profile: ProfileRequests) -> None:
    response = profile.change(APIClient(), {"full_name": "Ada Lovelace"})

    assert response.status_code == HTTPStatus.FORBIDDEN


def test_changing_the_profile_needs_the_csrf_token() -> None:
    UserFactory.create(email=ADA_EMAIL, full_name="Ada Byron")
    browser = browser_with_csrf_cookie()
    log_in(browser, login_form())

    response = browser.patch(reverse("users:me"), {"full_name": "Ada Lovelace"}, format="json")

    assert response.status_code == HTTPStatus.FORBIDDEN
    assert response.json() == {"detail": CSRF_CHECK_FAILED}


def test_whole_profile_cannot_be_replaced_with_put() -> None:
    response = logged_in_as(UserFactory.create()).put(
        reverse("users:me"), {"full_name": "Ada Lovelace"}, format="json"
    )

    assert response.status_code == HTTPStatus.METHOD_NOT_ALLOWED


def test_empty_change_keeps_the_profile(profile: ProfileRequests) -> None:
    ada = UserFactory.create(full_name="Ada Lovelace", default_avatar=DefaultAvatar.AVATAR_1)

    response = profile.change(logged_in_as(ada), {})

    assert response.status_code == HTTPStatus.OK
    assert response.json()["full_name"] == "Ada Lovelace"
    assert response.json()["default_avatar"] == DefaultAvatar.AVATAR_1
