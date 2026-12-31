from collections.abc import AsyncIterator

import pytest_asyncio
from asgiref.sync import sync_to_async
from django.db import connections


@pytest_asyncio.fixture
async def close_database_connections_of_consumers() -> AsyncIterator[None]:
    yield
    await sync_to_async(connections.close_all)()
