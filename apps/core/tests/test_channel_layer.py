from channels.layers import get_channel_layer
from django.test import override_settings

from config.settings import base


@override_settings(CHANNEL_LAYERS=base.CHANNEL_LAYERS)
def test_redis_connection_outlasts_the_wait_for_the_next_message() -> None:
    channel_layer = get_channel_layer()
    redis_connection = channel_layer.create_pool(0).make_connection()

    assert redis_connection.socket_timeout > channel_layer.brpop_timeout
