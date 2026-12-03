from typing import TYPE_CHECKING

from django.core.files.base import ContentFile
from django.core.files.storage import default_storage
from django.urls import reverse
from pytest_django import DjangoCaptureOnCommitCallbacks
from rest_framework.test import APIClient

from apps.users.models import User

from .sign_up import png_bytes

if TYPE_CHECKING:
    from rest_framework.response import _MonkeyPatchedResponse as ApiAnswer

PROFILE_NOT_EDITABLE = "Gäste und Google-Konten können ihr Profil nicht bearbeiten."


class ProfileRequests:
    def __init__(self, capture_on_commit_callbacks: DjangoCaptureOnCommitCallbacks) -> None:
        self.capture_on_commit_callbacks = capture_on_commit_callbacks

    def change(
        self, browser: APIClient, form: dict[str, object], *, sent_as: str = "multipart"
    ) -> ApiAnswer:
        with self.capture_on_commit_callbacks(execute=True):
            return browser.patch(reverse("users:me"), form, format=sent_as)


def logged_in_as(user: User) -> APIClient:
    browser = APIClient()
    browser.force_authenticate(user=user)
    return browser


def stored_avatar_named(name: str) -> str:
    return default_storage.save(name, ContentFile(png_bytes()))


def saved_version_of(user: User) -> User:
    return User.objects.get(pk=user.pk)
