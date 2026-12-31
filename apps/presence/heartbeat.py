import asyncio
from collections.abc import Awaitable, Callable

from channels.db import database_sync_to_async

from apps.presence import selectors
from apps.presence.services import refresh_connection


async def refresh_while(is_logged_in: Callable[[], Awaitable[bool]], channel_name: str) -> None:
    await wait_for_the_next_beat()
    while await is_logged_in():
        await database_sync_to_async(refresh_connection)(channel_name)
        await wait_for_the_next_beat()


async def wait_for_the_next_beat() -> None:
    await asyncio.sleep(selectors.REFRESH_INTERVAL.total_seconds())
