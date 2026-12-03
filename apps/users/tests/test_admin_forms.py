import pytest

from apps.users.forms import UserCreationAdminForm
from apps.users.models import DefaultAvatar

pytestmark = pytest.mark.django_db


def test_admin_needs_an_email_to_create_a_user() -> None:
    form = UserCreationAdminForm(
        data={
            "full_name": "Ada Lovelace",
            "default_avatar": DefaultAvatar.AVATAR_1,
            "usable_password": "false",
        }
    )

    assert not form.is_valid()
    assert "email" in form.errors
