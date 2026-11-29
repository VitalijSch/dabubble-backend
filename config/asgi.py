import os

from django.conf import settings
from django.core.asgi import get_asgi_application
from django.core.handlers.asgi import ASGIHandler


def route_http_and_websockets(http_application: ASGIHandler) -> object:
    from channels.auth import AuthMiddlewareStack
    from channels.routing import ProtocolTypeRouter, URLRouter
    from channels.security.websocket import OriginValidator

    from config.routing import websocket_urlpatterns

    return ProtocolTypeRouter(
        {
            "http": http_application,
            "websocket": OriginValidator(
                AuthMiddlewareStack(URLRouter(websocket_urlpatterns)),
                settings.WEBSOCKET_ALLOWED_ORIGINS,
            ),
        }
    )


os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings.production")
application = route_http_and_websockets(get_asgi_application())
