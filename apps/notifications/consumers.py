import asyncio
from collections.abc import Mapping

from asgiref.typing import ASGIReceiveCallable, ASGISendCallable, WebSocketScope
from channels.db import database_sync_to_async
from channels.generic.websocket import AsyncJsonWebsocketConsumer

from apps.core.consumers import CLOSE_CODE_UNAUTHENTICATED
from apps.notifications.selectors import is_still_logged_in
from apps.notifications.services import group_of, group_of_session
from apps.presence.heartbeat import start_heartbeat
from apps.presence.services import close_connection, open_connection


class NotificationsConsumer(AsyncJsonWebsocketConsumer):
    heartbeat: asyncio.Task[None] | None = None

    async def __call__(
        self, scope: WebSocketScope, receive: ASGIReceiveCallable, send: ASGISendCallable
    ) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            await self.stop_counting_as_online()

    async def connect(self) -> None:
        user = self.scope.get("user")
        if user is None or not user.is_authenticated:
            await self.close(code=CLOSE_CODE_UNAUTHENTICATED)
            return
        await self.join(group_of(user.pk))
        session_key = self.scope["session"].session_key
        await self.join(group_of_session(session_key))
        if not await is_still_logged_in(user, session_key):
            await self.close(code=CLOSE_CODE_UNAUTHENTICATED)
            return
        await database_sync_to_async(open_connection)(user, self.channel_name)
        self.heartbeat = start_heartbeat(self.channel_name)
        await self.accept()

    async def join(self, group: str) -> None:
        self.groups.append(group)
        await self.channel_layer.group_add(group, self.channel_name)

    async def stop_counting_as_online(self) -> None:
        if self.heartbeat is not None:
            self.heartbeat.cancel()
        await database_sync_to_async(close_connection)(self.channel_name)

    async def deliver_event(self, message: Mapping[str, object]) -> None:
        await self.send_json(message["event"])

    async def close_tab(self, _message: Mapping[str, object]) -> None:
        await self.close(code=CLOSE_CODE_UNAUTHENTICATED)
