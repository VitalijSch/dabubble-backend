from collections.abc import Callable
from dataclasses import dataclass
from http import HTTPStatus

import pytest
from pytest_django.fixtures import Settings

from apps.users.google_pictures import PICTURE_TIMEOUT_SECONDS
from apps.users.models import DefaultAvatar, User

from .factories import UserFactory
from .fake_google import ADA_GOOGLE_SUB, ADA_PICTURE_URL, FakeGoogle
from .google_login import frontend_query_of, log_in_with_google
from .log_in import ADA_EMAIL, browser_without_csrf_cookie, current_user
from .sign_up import image_bytes, png_bytes

pytestmark = pytest.mark.django_db

SUCCESS = {"result": "success"}


type LogInWithGoogle = Callable[[], User]


@dataclass(frozen=True)
class PictureType:
    content_type: str
    image_format: str
    extension: str

    def __str__(self) -> str:
        return self.content_type


@pytest.fixture
def google_user_after_login(google: FakeGoogle) -> LogInWithGoogle:
    def log_in() -> User:
        response = log_in_with_google(browser_without_csrf_cookie(), google)
        assert frontend_query_of(response) == SUCCESS
        return User.objects.get(google_sub=ADA_GOOGLE_SUB)

    return log_in


def has_default_avatar(user: User) -> bool:
    return user.default_avatar == DefaultAvatar.AVATAR_0 and not user.avatar


def test_first_profile_load_after_the_google_login_already_shows_the_google_picture(
    google: FakeGoogle,
) -> None:
    browser = browser_without_csrf_cookie()

    log_in_with_google(browser, google)

    profile = current_user(browser).json()
    assert profile["avatar"] is not None
    assert profile["default_avatar"] == ""


def test_new_google_user_gets_the_google_picture_as_avatar(
    google_user_after_login: LogInWithGoogle,
) -> None:
    user = google_user_after_login()

    assert user.default_avatar == ""
    assert str(user.avatar).endswith(".png")
    assert user.avatar.read() == png_bytes()


@pytest.mark.parametrize(
    "picture_type",
    [
        PictureType("image/jpeg", "JPEG", ".jpg"),
        PictureType("image/png", "PNG", ".png"),
        PictureType("image/webp", "WEBP", ".webp"),
        PictureType("image/jpeg; charset=binary", "JPEG", ".jpg"),
    ],
    ids=str,
)
def test_google_picture_is_stored_with_the_extension_of_its_type(
    google: FakeGoogle, google_user_after_login: LogInWithGoogle, picture_type: PictureType
) -> None:
    google.picture.content_type = picture_type.content_type
    google.picture.body = image_bytes(picture_type.image_format)

    user = google_user_after_login()

    assert str(user.avatar).endswith(picture_type.extension)


def test_google_user_without_a_picture_keeps_the_default_avatar(
    google: FakeGoogle, google_user_after_login: LogInWithGoogle
) -> None:
    del google.person["picture"]

    user = google_user_after_login()

    assert has_default_avatar(user)


@pytest.mark.parametrize(
    "status",
    [HTTPStatus.NOT_FOUND, HTTPStatus.INTERNAL_SERVER_ERROR, HTTPStatus.FOUND],
)
def test_picture_google_does_not_deliver_leaves_the_default_avatar_and_the_login_works(
    google: FakeGoogle,
    google_user_after_login: LogInWithGoogle,
    status: HTTPStatus,
) -> None:
    google.picture.status = status

    user = google_user_after_login()

    assert has_default_avatar(user)


def test_picture_that_is_not_an_image_leaves_the_default_avatar(
    google: FakeGoogle, google_user_after_login: LogInWithGoogle
) -> None:
    google.picture.body = b"<html>not a picture</html>"

    user = google_user_after_login()

    assert has_default_avatar(user)


def test_picture_of_a_type_avatars_do_not_allow_leaves_the_default_avatar(
    google: FakeGoogle, google_user_after_login: LogInWithGoogle
) -> None:
    google.picture.content_type = "image/gif"
    google.picture.body = image_bytes("GIF")

    user = google_user_after_login()

    assert has_default_avatar(user)


def test_picture_of_exactly_the_largest_avatar_size_is_used(
    google_user_after_login: LogInWithGoogle,
    settings: Settings,
) -> None:
    settings.AVATAR_MAX_UPLOAD_SIZE = len(png_bytes())

    user = google_user_after_login()

    assert user.avatar.read() == png_bytes()


def test_picture_larger_than_the_largest_avatar_size_leaves_the_default_avatar(
    google_user_after_login: LogInWithGoogle,
    settings: Settings,
) -> None:
    settings.AVATAR_MAX_UPLOAD_SIZE = len(png_bytes()) - 1

    user = google_user_after_login()

    assert has_default_avatar(user)


@pytest.mark.parametrize(
    "picture_url",
    [
        "https://attacker.example.com/ada.png",
        "http://lh3.googleusercontent.com/a/ada-lovelace=s96-c",
        "https://attackergoogleusercontent.com/a/ada-lovelace=s96-c",
        "https://lh3.googleusercontent.com.attacker.example.com/a/ada",
        "http://localhost:8000/admin/",
        "not a web address",
    ],
)
def test_picture_outside_googles_picture_host_is_never_downloaded(
    google: FakeGoogle,
    google_user_after_login: LogInWithGoogle,
    picture_url: str,
) -> None:
    google.person["picture"] = picture_url

    user = google_user_after_login()

    assert has_default_avatar(user)
    assert picture_url not in google.requested_urls


def test_linking_an_existing_account_keeps_its_avatar(
    google: FakeGoogle, google_user_after_login: LogInWithGoogle
) -> None:
    UserFactory.create(email=ADA_EMAIL, default_avatar=DefaultAvatar.AVATAR_3)

    user = google_user_after_login()

    assert user.default_avatar == DefaultAvatar.AVATAR_3
    assert not user.avatar
    assert ADA_PICTURE_URL not in google.requested_urls


def test_returning_google_user_keeps_their_avatar_when_the_google_picture_changed(
    google: FakeGoogle, google_user_after_login: LogInWithGoogle
) -> None:
    UserFactory.create(google_sub=ADA_GOOGLE_SUB, default_avatar=DefaultAvatar.AVATAR_0)

    user = google_user_after_login()

    assert has_default_avatar(user)
    assert ADA_PICTURE_URL not in google.requested_urls


def test_picture_download_waits_only_a_few_seconds_for_google(
    google: FakeGoogle, google_user_after_login: LogInWithGoogle
) -> None:
    google_user_after_login()

    assert google.picture_timeout == PICTURE_TIMEOUT_SECONDS


def test_picture_google_is_too_slow_for_leaves_the_default_avatar_and_the_login_works(
    google: FakeGoogle, google_user_after_login: LogInWithGoogle
) -> None:
    google.picture.is_too_slow = True

    user = google_user_after_login()

    assert has_default_avatar(user)


def test_why_the_picture_was_not_used_is_logged_without_the_picture_address(
    google: FakeGoogle,
    google_user_after_login: LogInWithGoogle,
    caplog: pytest.LogCaptureFixture,
) -> None:
    google.picture.status = HTTPStatus.NOT_FOUND

    google_user_after_login()

    assert "status 404" in caplog.text
    assert ADA_PICTURE_URL not in caplog.text


def test_google_user_without_a_picture_logs_no_warning(
    google: FakeGoogle,
    google_user_after_login: LogInWithGoogle,
    caplog: pytest.LogCaptureFixture,
) -> None:
    del google.person["picture"]

    google_user_after_login()

    assert caplog.text == ""
