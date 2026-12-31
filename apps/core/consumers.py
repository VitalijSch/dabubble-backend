from channels.generic.websocket import AsyncJsonWebsocketConsumer

CLOSE_CODE_SERVER_ERROR = 1011
CLOSE_CODE_UNAUTHENTICATED = 4401


class PingConsumer(AsyncJsonWebsocketConsumer):
    async def connect(self) -> None:
        user = self.scope.get("user")
        if user is None or not user.is_authenticated:
            await self.close(code=CLOSE_CODE_UNAUTHENTICATED)
            return
        await self.accept()

    async def receive_json(self, content: object, **_kwargs: object) -> None:
        if isinstance(content, dict) and content.get("type") == "ping":
            await self.send_json({"type": "pong"})
