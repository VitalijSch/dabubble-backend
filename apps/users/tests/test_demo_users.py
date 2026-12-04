import pytest

from apps.users.models import User
from apps.users.services.demo_users import DEMO_PEOPLE, find_or_create_demo_users

from .factories import UserFactory

pytestmark = pytest.mark.django_db


def test_every_demo_person_gets_a_demo_user() -> None:
    demo_users = find_or_create_demo_users()

    demo_names = [person.full_name for person in DEMO_PEOPLE]
    assert [user.full_name for user in demo_users] == demo_names
    assert all(user.is_demo for user in demo_users)


def test_demo_users_are_active_members_not_guests() -> None:
    demo_users = find_or_create_demo_users()

    assert all(user.is_active and not user.is_guest for user in demo_users)


def test_nobody_can_log_in_as_a_demo_user() -> None:
    demo_users = find_or_create_demo_users()

    assert not any(user.has_usable_password() for user in demo_users)


def test_demo_users_are_created_only_once() -> None:
    first = find_or_create_demo_users()

    again = find_or_create_demo_users()

    assert again == first
    assert User.objects.filter(is_demo=True).count() == len(DEMO_PEOPLE)


def test_new_user_is_not_a_demo_user() -> None:
    assert not UserFactory.create().is_demo
