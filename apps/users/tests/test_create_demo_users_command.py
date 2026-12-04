from io import StringIO

import pytest
from django.core.management import call_command

from apps.users.models import User
from apps.users.services.demo_users import DEMO_PEOPLE

pytestmark = pytest.mark.django_db


def run_create_demo_users() -> str:
    output = StringIO()
    call_command("create_demo_users", stdout=output)
    return output.getvalue()


def test_command_creates_the_demo_users() -> None:
    run_create_demo_users()

    assert User.objects.filter(is_demo=True).count() == len(DEMO_PEOPLE)


def test_command_says_how_many_demo_users_are_ready() -> None:
    assert run_create_demo_users() == f"{len(DEMO_PEOPLE)} demo users are ready.\n"


def test_running_the_command_twice_adds_no_more_demo_users() -> None:
    run_create_demo_users()
    run_create_demo_users()

    assert User.objects.filter(is_demo=True).count() == len(DEMO_PEOPLE)
