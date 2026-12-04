from typing import TYPE_CHECKING

from django.urls import reverse
from rest_framework.test import APIClient

if TYPE_CHECKING:
    from rest_framework.response import _MonkeyPatchedResponse as ApiAnswer

GRACE_EMAIL = "grace@example.com"


def send_invitation(browser: APIClient, email: str = GRACE_EMAIL) -> ApiAnswer:
    return browser.post(reverse("friends:invitations"), {"email": email}, format="json")


def email_errors_of(answer: ApiAnswer) -> list[str]:
    errors: list[str] = answer.json()["email"]
    return errors
