from datetime import timedelta

import pytest
from asgiref.sync import sync_to_async
from django.contrib.sessions.models import Session
from django.utils import timezone

from apps.notifications.selectors import is_still_logged_in
from apps.users.models import User

from .browser_tabs import LAPTOP_SESSION, PHONE_SESSION, a_user, find_or_create_login

pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.django_db(transaction=True),
    pytest.mark.usefixtures("close_database_connections_of_consumers"),
]

NEW_PASSWORD = "n3w-staple-lighthouse"


async def test_a_user_stays_logged_in_while_nothing_changes() -> None:
    alice = await a_user_logged_in_on_the_laptop()

    assert await is_still_logged_in(alice, LAPTOP_SESSION)


async def test_a_new_password_ends_the_login() -> None:
    alice = await a_user_logged_in_on_the_laptop()
    alice.set_password(NEW_PASSWORD)
    await alice.asave()

    assert not await is_still_logged_in(alice, LAPTOP_SESSION)


async def test_deactivating_an_account_ends_its_login() -> None:
    alice = await a_user_logged_in_on_the_laptop()
    alice.is_active = False
    await alice.asave()

    assert not await is_still_logged_in(alice, LAPTOP_SESSION)


async def test_deleting_an_account_ends_its_login() -> None:
    alice = await a_user_logged_in_on_the_laptop()
    await User.objects.filter(pk=alice.pk).adelete()

    assert not await is_still_logged_in(alice, LAPTOP_SESSION)


async def test_an_expired_session_ends_the_login() -> None:
    alice = await a_user_logged_in_on_the_laptop()
    a_moment_ago = timezone.now() - timedelta(seconds=1)
    await Session.objects.filter(pk=LAPTOP_SESSION).aupdate(expire_date=a_moment_ago)

    assert not await is_still_logged_in(alice, LAPTOP_SESSION)


async def test_a_session_that_does_not_exist_is_no_login() -> None:
    alice = await a_user_logged_in_on_the_laptop()

    assert not await is_still_logged_in(alice, PHONE_SESSION)


async def test_the_session_of_someone_else_is_no_login() -> None:
    await a_user_logged_in_on_the_laptop()
    bob = await a_user()

    assert not await is_still_logged_in(bob, LAPTOP_SESSION)


async def a_user_logged_in_on_the_laptop() -> User:
    user = await a_user()
    await sync_to_async(find_or_create_login)(user, LAPTOP_SESSION)
    return user
