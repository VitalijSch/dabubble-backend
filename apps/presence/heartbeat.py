import asyncio

from channels.db import database_sync_to_async

from apps.presence import selectors
from apps.presence.services import refresh_connection


def start_heartbeat(channel_name: str) -> asyncio.Task[None]:
    return asyncio.create_task(refresh_until_cancelled(channel_name))


async def refresh_until_cancelled(channel_name: str) -> None:
    while True:
        await asyncio.sleep(selectors.REFRESH_INTERVAL.total_seconds())
        await database_sync_to_async(refresh_connection)(channel_name)
