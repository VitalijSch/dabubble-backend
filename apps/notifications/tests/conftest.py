from collections.abc import AsyncIterator
from datetime import timedelta

import pytest
import pytest_asyncio
from asgiref.sync import sync_to_async
from django.db import connections

from apps.presence import selectors

FAST_REFRESH_INTERVAL = timedelta(milliseconds=10)


@pytest_asyncio.fixture
async def close_database_connections_of_consumers() -> AsyncIterator[None]:
    yield
    await sync_to_async(connections.close_all)()


@pytest.fixture
def fast_heartbeat(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(selectors, "REFRESH_INTERVAL", FAST_REFRESH_INTERVAL)
