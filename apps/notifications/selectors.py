from importlib import import_module

from channels.auth import get_user
from django.conf import settings

from apps.users.models import User


async def is_still_logged_in(user: User, session_key: str) -> bool:
    stored_session = import_module(settings.SESSION_ENGINE).SessionStore(session_key)
    current_user = await get_user({"session": stored_session})
    return bool(current_user == user)
