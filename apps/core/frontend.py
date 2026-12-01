from urllib.parse import urlencode

from django.conf import settings


def frontend_page(path: str) -> str:
    return f"{settings.FRONTEND_URL.rstrip('/')}{path}"


def frontend_link(path: str, query: dict[str, str]) -> str:
    return f"{frontend_page(path)}?{urlencode(query)}"
