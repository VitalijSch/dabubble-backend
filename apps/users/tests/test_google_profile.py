import pytest
from django.core.files.base import ContentFile
from django.core.files.storage import default_storage

from apps.users.models import GOOGLE_PICTURE_URL_MAX_LENGTH, DefaultAvatar, User

from .factories import GoogleUserFactory, UserFactory
from .fake_google import ADA_GOOGLE_NAME, ADA_GOOGLE_SUB, ADA_PICTURE_URL, FakeGoogle
from .google_login import frontend_query_of, log_in_with_google
from .log_in import ADA_EMAIL, browser_without_csrf_cookie, current_user
from .sign_up import png_bytes

pytestmark = pytest.mark.django_db

SUCCESS = {"result": "success"}
ADA_NEW_PICTURE_URL = "https://lh3.googleusercontent.com/a/ada-lovelace-in-1840=s96-c"
GOOGLE_PICTURE_URL_START = "https://lh3.googleusercontent.com/a/"


def log_in_as_ada(google: FakeGoogle) -> User:
    response = log_in_with_google(browser_without_csrf_cookie(), google)
    assert frontend_query_of(response) == SUCCESS
    return User.objects.get(google_sub=ADA_GOOGLE_SUB)


def profile_after_google_login(google: FakeGoogle) -> dict[str, object]:
    browser = browser_without_csrf_cookie()
    log_in_with_google(browser, google)
    profile: dict[str, object] = current_user(browser).json()
    return profile


def has_default_avatar(user: User) -> bool:
    return (
        user.default_avatar == DefaultAvatar.AVATAR_0
        and not user.avatar
        and not user.google_picture_url
    )


def stored_avatar_named(name: str) -> str:
    return default_storage.save(name, ContentFile(png_bytes()))


def test_new_google_user_shows_the_google_picture_as_avatar(google: FakeGoogle) -> None:
    profile = profile_after_google_login(google)

    assert profile["avatar"] == ADA_PICTURE_URL
    assert profile["default_avatar"] == ""


def test_google_picture_is_neither_downloaded_nor_stored(google: FakeGoogle) -> None:
    user = log_in_as_ada(google)

    assert not user.avatar
    assert ADA_PICTURE_URL not in google.requested_urls


def test_returning_google_user_shows_the_picture_they_changed_at_google(
    google: FakeGoogle,
) -> None:
    log_in_as_ada(google)
    google.person["picture"] = ADA_NEW_PICTURE_URL

    profile = profile_after_google_login(google)

    assert profile["avatar"] == ADA_NEW_PICTURE_URL


def test_returning_google_user_shows_the_name_they_changed_at_google(
    google: FakeGoogle,
) -> None:
    log_in_as_ada(google)
    google.person["name"] = "Augusta Ada King"

    profile = profile_after_google_login(google)

    assert profile["full_name"] == "Augusta Ada King"


def test_email_account_with_the_same_email_keeps_its_own_name_and_avatar(
    google: FakeGoogle,
) -> None:
    ada = UserFactory.create(
        email=ADA_EMAIL, full_name="Ada from the sign-up", default_avatar=DefaultAvatar.AVATAR_3
    )

    google_ada = log_in_as_ada(google)

    ada.refresh_from_db()
    assert ada.full_name == "Ada from the sign-up"
    assert ada.default_avatar == DefaultAvatar.AVATAR_3
    assert google_ada.full_name == ADA_GOOGLE_NAME


def test_google_user_without_a_picture_gets_the_default_avatar(google: FakeGoogle) -> None:
    del google.person["picture"]

    user = log_in_as_ada(google)

    assert has_default_avatar(user)


def test_google_user_who_removed_the_picture_at_google_gets_the_default_avatar_back(
    google: FakeGoogle,
) -> None:
    log_in_as_ada(google)
    del google.person["picture"]

    user = log_in_as_ada(google)

    assert has_default_avatar(user)


@pytest.mark.parametrize(
    "picture_url",
    [
        "https://attacker.example.com/ada.png",
        "http://lh3.googleusercontent.com/a/ada-lovelace=s96-c",
        "https://attackergoogleusercontent.com/a/ada-lovelace=s96-c",
        "https://lh3.googleusercontent.com.attacker.example.com/a/ada",
        "javascript:alert(1)//.googleusercontent.com",
        "not a web address",
    ],
)
def test_picture_outside_googles_picture_host_is_never_shown(
    google: FakeGoogle, picture_url: str
) -> None:
    google.person["picture"] = picture_url

    user = log_in_as_ada(google)

    assert has_default_avatar(user)


def test_picture_address_of_exactly_the_longest_length_is_shown(google: FakeGoogle) -> None:
    longest_url = GOOGLE_PICTURE_URL_START.ljust(GOOGLE_PICTURE_URL_MAX_LENGTH, "a")
    google.person["picture"] = longest_url

    user = log_in_as_ada(google)

    assert user.google_picture_url == longest_url


def test_picture_address_longer_than_the_longest_length_gets_the_default_avatar(
    google: FakeGoogle,
) -> None:
    google.person["picture"] = GOOGLE_PICTURE_URL_START.ljust(
        GOOGLE_PICTURE_URL_MAX_LENGTH + 1, "a"
    )

    user = log_in_as_ada(google)

    assert has_default_avatar(user)


def test_picture_stored_by_an_earlier_google_login_is_deleted(google: FakeGoogle) -> None:
    stored_name = stored_avatar_named("avatars/ada-from-google.png")
    GoogleUserFactory.create(google_sub=ADA_GOOGLE_SUB, avatar=stored_name, default_avatar="")

    user = log_in_as_ada(google)

    assert user.google_picture_url == ADA_PICTURE_URL
    assert not user.avatar
    assert not default_storage.exists(stored_name)
