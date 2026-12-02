import io
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urlsplit

from django.core import mail
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from PIL import Image
from pytest_django import DjangoCaptureOnCommitCallbacks
from rest_framework.test import APIClient

from apps.users.models import DefaultAvatar

if TYPE_CHECKING:
    from rest_framework.response import _MonkeyPatchedResponse as ApiAnswer

STRONG_PASSWORD = "c0rrect-horse-battery"
LINK_UNUSABLE = "Dieser Link ist ungültig, abgelaufen oder wurde bereits verwendet."


class SignUpRequests:
    def __init__(self, capture_on_commit_callbacks: DjangoCaptureOnCommitCallbacks) -> None:
        self.capture_on_commit_callbacks = capture_on_commit_callbacks

    def __call__(self, form: dict[str, object], *, sent_as: str = "multipart") -> ApiAnswer:
        with self.capture_on_commit_callbacks(execute=True):
            return APIClient().post(reverse("users:sign-up"), form, format=sent_as)


def png_file(name: str = "me.png") -> SimpleUploadedFile:
    return SimpleUploadedFile(name, png_bytes(), content_type="image/png")


def png_bytes() -> bytes:
    return image_bytes("PNG")


def image_bytes(image_format: str) -> bytes:
    buffer = io.BytesIO()
    Image.new("RGB", (8, 8), "red").save(buffer, format=image_format)
    return buffer.getvalue()


def sign_up_form(**overrides: object) -> dict[str, object]:
    form: dict[str, object] = {
        "full_name": "Ada Lovelace",
        "email": "ada@example.com",
        "password": STRONG_PASSWORD,
        "default_avatar": DefaultAvatar.AVATAR_3,
        "accept_privacy_policy": True,
    } | overrides
    return {field: sent for field, sent in form.items() if sent is not None}


def first_step_form(**overrides: object) -> dict[str, object]:
    return {
        field: sent
        for field, sent in sign_up_form(**overrides).items()
        if field != "default_avatar"
    }


def check_first_step(form: dict[str, object]) -> ApiAnswer:
    return APIClient().post(reverse("users:sign-up-check"), form, format="json")


def verification_link_query() -> dict[str, str]:
    body = str(mail.outbox[-1].body)
    link = next(word for word in body.split() if "/verify-email?" in word)
    query = parse_qs(urlsplit(link).query)
    return {"uid": query["uid"][0], "token": query["token"][0]}


def verify_email(query: dict[str, str]) -> ApiAnswer:
    return APIClient().post(reverse("users:verify-email"), query, format="json")
