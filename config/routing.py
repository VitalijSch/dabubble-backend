from django.urls import path

from apps.core.consumers import PingConsumer
from apps.notifications.consumers import NotificationsConsumer

websocket_urlpatterns = [
    path("ws/ping/", PingConsumer.as_asgi()),
    path("ws/notifications/", NotificationsConsumer.as_asgi()),
]
