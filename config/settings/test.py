import secrets

from .base import *

PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]

MAILERS = {"default": {"BACKEND": "django.core.mail.backends.locmem.EmailBackend"}}
TASKS = {"default": {"BACKEND": "django.tasks.backends.immediate.ImmediateBackend"}}
CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
CHANNEL_LAYERS = {"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}}
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.InMemoryStorage"},
    "staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"},
}

API_DOCS_ENABLED = True
GOOGLE_CLIENT_ID = "dabubble-test.apps.googleusercontent.com"
GOOGLE_CLIENT_SECRET = secrets.token_urlsafe()
WEBSOCKET_ALLOWED_ORIGINS = ["http://testserver"]

WHITENOISE_AUTOREFRESH = True
