import pytest
from asgiref.sync import sync_to_async

from apps.core.consumers import CLOSE_CODE_UNAUTHENTICATED
from apps.presence.selectors import is_online
from apps.users.models import User

from .browser_tabs import LAPTOP_SESSION, a_tab_of, a_user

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


async def change_password_of(user: User) -> None:
    user.set_password(NEW_PASSWORD)
    await user.asave()
