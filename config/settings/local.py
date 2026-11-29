from .base import *

LOCAL_FRONTEND_ORIGIN = "http://localhost:3000"
LOCAL_BACKEND_ORIGIN = "http://localhost:8000"

DEBUG = True
ALLOWED_HOSTS = ["localhost", "127.0.0.1"]

INSTALLED_APPS += ["debug_toolbar"]
MIDDLEWARE.insert(
    MIDDLEWARE.index("django.middleware.common.CommonMiddleware") + 1,
    "debug_toolbar.middleware.DebugToolbarMiddleware",
)
INTERNAL_IPS = ["127.0.0.1"]

if not env.bool("DJANGO_LOCAL_SEND_EMAIL", default=False):
    MAILERS = {"default": {"BACKEND": "django.core.mail.backends.console.EmailBackend"}}

API_DOCS_ENABLED = True

CORS_ALLOWED_ORIGINS = env.list("DJANGO_CORS_ALLOWED_ORIGINS", default=[LOCAL_FRONTEND_ORIGIN])
CSRF_TRUSTED_ORIGINS = env.list("DJANGO_CSRF_TRUSTED_ORIGINS", default=[LOCAL_FRONTEND_ORIGIN])
WEBSOCKET_ALLOWED_ORIGINS = env.list(
    "DJANGO_WEBSOCKET_ALLOWED_ORIGINS", default=[LOCAL_FRONTEND_ORIGIN, LOCAL_BACKEND_ORIGIN]
)
