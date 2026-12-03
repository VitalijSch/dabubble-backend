import pytest
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.db import IntegrityError

from apps.users.models import DefaultAvatar, User

from .factories import BOTH_ACCOUNTS, DEFAULT_PASSWORD, GoogleUserFactory, UserFactory

pytestmark = pytest.mark.django_db

GOOGLE_PICTURE_URL = "https://lh3.googleusercontent.com/a/ada=s96-c"


def test_project_uses_the_custom_user_model() -> None:
    assert get_user_model() is User


def test_new_user_email_is_stored_in_lower_case() -> None:
    user = User.objects.create_user(email="Ada@Example.com", password="s3cret-pass")

    assert user.email == "ada@example.com"


def test_new_user_can_log_in_with_the_password() -> None:
    user = User.objects.create_user(email="ada@example.com", password="s3cret-pass")

    assert user.check_password("s3cret-pass")


def test_new_user_is_not_staff() -> None:
    user = User.objects.create_user(email="ada@example.com", password="s3cret-pass")

    assert not user.is_staff
    assert not user.is_superuser


def test_user_is_shown_by_email() -> None:
    assert str(UserFactory.build(email="ada@example.com")) == "ada@example.com"


def test_new_user_needs_an_email() -> None:
    with pytest.raises(ValueError, match="email"):
        User.objects.create_user(email="", password="x")


def test_superuser_may_use_the_admin_with_every_permission() -> None:
    admin = User.objects.create_superuser(email="admin@example.com", password="s3cret-pass")

    assert admin.is_staff
    assert admin.is_superuser


@pytest.mark.parametrize("missing_right", ["is_staff", "is_superuser"])
def test_superuser_without_full_rights_is_refused(missing_right: str) -> None:
    with pytest.raises(ValueError, match=missing_right):
        User.objects.create_superuser(
            email="admin@example.com", password="s3cret-pass", **{missing_right: False}
        )


def test_email_is_unique() -> None:
    UserFactory.create(email="taken@example.com")

    with pytest.raises(IntegrityError):
        UserFactory.create(email="taken@example.com")


def test_factory_creates_user_with_password() -> None:
    user = UserFactory.create()

    assert user.pk is not None
    assert user.check_password(DEFAULT_PASSWORD)


def test_user_needs_exactly_one_avatar() -> None:
    with pytest.raises(IntegrityError):
        UserFactory.create(default_avatar="")


def test_user_cannot_have_two_avatars() -> None:
    with pytest.raises(IntegrityError):
        UserFactory.create(avatar="avatars/x.png", default_avatar=DefaultAvatar.AVATAR_1)


def test_user_cannot_have_a_google_picture_and_a_default_avatar() -> None:
    with pytest.raises(IntegrityError):
        UserFactory.create(
            google_picture_url=GOOGLE_PICTURE_URL, default_avatar=DefaultAvatar.AVATAR_1
        )


def test_user_with_only_a_google_picture_has_exactly_one_avatar() -> None:
    user = UserFactory.create(google_picture_url=GOOGLE_PICTURE_URL, default_avatar="")

    user.clean()

    assert user.google_picture_url == GOOGLE_PICTURE_URL


def test_clean_reports_a_google_picture_next_to_a_default_avatar() -> None:
    user = UserFactory.build(
        google_picture_url=GOOGLE_PICTURE_URL, default_avatar=DefaultAvatar.AVATAR_1
    )

    with pytest.raises(ValidationError) as error:
        user.clean()

    assert "default_avatar" in error.value.message_dict


def test_account_cannot_log_in_by_email_and_by_google_at_once() -> None:
    with pytest.raises(IntegrityError):
        UserFactory.create(google_sub="google-ada", google_email="ada@example.com")


def test_account_needs_a_way_to_log_in() -> None:
    with pytest.raises(IntegrityError):
        UserFactory.create(email=None)


def test_google_account_needs_its_google_email() -> None:
    with pytest.raises(IntegrityError):
        GoogleUserFactory.create(google_email="")


def test_email_account_and_google_account_may_share_an_email() -> None:
    UserFactory.create(email="ada@example.com")

    GoogleUserFactory.create(google_email="ada@example.com")

    assert User.objects.count() == BOTH_ACCOUNTS


def test_google_account_is_shown_by_its_google_email() -> None:
    assert str(GoogleUserFactory.build(google_email="ada@gmail.com")) == "ada@gmail.com"


def test_clean_leaves_the_missing_email_of_a_google_account_missing() -> None:
    user = GoogleUserFactory.build()

    user.clean()

    assert user.email is None


def test_clean_reports_missing_avatar() -> None:
    user = UserFactory.build(default_avatar="")

    with pytest.raises(ValidationError) as error:
        user.clean()

    assert "default_avatar" in error.value.message_dict


def test_clean_reports_two_avatars() -> None:
    user = UserFactory.build(avatar="avatars/x.png", default_avatar=DefaultAvatar.AVATAR_1)

    with pytest.raises(ValidationError) as error:
        user.clean()

    assert "default_avatar" in error.value.message_dict


def test_clean_stores_email_in_lower_case() -> None:
    user = UserFactory.build(email=" Ada@Example.COM ")

    user.clean()

    assert user.email == "ada@example.com"


def test_superuser_gets_the_placeholder_avatar() -> None:
    admin = User.objects.create_superuser(email="root@example.com", password="s3cret-pass")

    assert admin.default_avatar == DefaultAvatar.AVATAR_0


def test_new_user_without_avatar_gets_the_placeholder_avatar() -> None:
    user = User.objects.create_user(email="ada@example.com", password="s3cret-pass")

    assert user.default_avatar == DefaultAvatar.AVATAR_0
