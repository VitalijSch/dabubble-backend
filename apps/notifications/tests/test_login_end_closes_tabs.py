import pytest
from asgiref.sync import sync_to_async

from apps.core.consumers import CLOSE_CODE_UNAUTHENTICATED
from apps.friends.tests.factories import FriendshipFactory
from apps.presence.selectors import is_online
from apps.users.models import User
from apps.users.tests.factories import UserFactory
from apps.users.tests.log_in import (
    ADA_EMAIL,
    browser_with_csrf_cookie,
    log_in,
    log_in_as_guest,
    login_form,
    session_id_of,
)

from .browser_tabs import (
    LAPTOP_SESSION,
    PHONE_SESSION,
    a_tab_of,
    a_user,
    connect_as,
    wait_until_the_server_closes,
)

pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.django_db(transaction=True),
    pytest.mark.usefixtures("close_database_connections_of_consumers"),
]

NEW_PASSWORD = "n3w-staple-lighthouse"


async def test_a_tab_whose_password_changes_while_it_connects_is_refused() -> None:
    ada = await a_user()
    tab = await a_tab_of(ada, LAPTOP_SESSION)
    await change_password_of(ada)

    connected, code = await tab.connect()

    assert not connected
    assert code == CLOSE_CODE_UNAUTHENTICATED
    assert not await sync_to_async(is_online)(ada)
    await tab.disconnect()


@pytest.mark.usefixtures("fast_heartbeat")
async def test_open_tabs_close_after_a_password_change() -> None:
    ada = await a_user()
    tab = await connect_as(ada)

    await change_password_of(ada)

    assert await wait_until_the_server_closes(tab) == CLOSE_CODE_UNAUTHENTICATED
    assert not await sync_to_async(is_online)(ada)


@pytest.mark.usefixtures("fast_heartbeat")
async def test_tabs_of_a_guest_close_when_the_browser_logs_in_to_an_account() -> None:
    await sync_to_async(UserFactory.create)(email=ADA_EMAIL)
    browser = await sync_to_async(browser_with_csrf_cookie)()
    guest_id = (await sync_to_async(log_in_as_guest)(browser)).json()["id"]
    guest = await User.objects.aget(pk=guest_id)
    tab = await connect_as(guest, session_id_of(browser))

    await sync_to_async(log_in)(browser, login_form())

    assert await wait_until_the_server_closes(tab) == CLOSE_CODE_UNAUTHENTICATED
    assert not await sync_to_async(is_online)(guest)


@pytest.mark.usefixtures("fast_heartbeat")
async def test_a_friend_hears_when_a_login_ends() -> None:
    ada, grace = await a_user(), await a_user()
    await sync_to_async(FriendshipFactory.create)(inviter=grace, invitee=ada)
    graces_tab = await connect_as(grace, PHONE_SESSION)
    adas_tab = await connect_as(ada)
    assert await graces_tab.receive_json_from() == {"type": "friend.online", "friend_id": ada.pk}

    await change_password_of(ada)
    await wait_until_the_server_closes(adas_tab)

    assert await graces_tab.receive_json_from() == {"type": "friend.offline", "friend_id": ada.pk}
    await graces_tab.disconnect()


async def change_password_of(user: User) -> None:
    user.set_password(NEW_PASSWORD)
    await user.asave()
