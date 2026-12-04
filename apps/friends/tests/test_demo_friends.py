import pytest

from apps.friends.selectors import visible_users
from apps.friends.services import befriend_demo_users
from apps.users.services.demo_users import find_or_create_demo_users
from apps.users.tests.factories import GuestFactory, UserFactory

pytestmark = pytest.mark.django_db


def test_guest_becomes_friends_with_every_demo_user() -> None:
    demo_users = find_or_create_demo_users()
    guest = GuestFactory.create()

    befriend_demo_users(guest)

    assert set(visible_users(guest)) == set(demo_users)


def test_guest_does_not_become_friends_with_members() -> None:
    member = UserFactory.create()
    guest = GuestFactory.create()

    befriend_demo_users(guest)

    assert member not in visible_users(guest)


def test_without_demo_users_the_guest_has_no_friends() -> None:
    guest = GuestFactory.create()

    befriend_demo_users(guest)

    assert list(visible_users(guest)) == []
