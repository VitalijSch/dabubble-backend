from datetime import datetime
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urlsplit

import pytest
from django.core import mail
from django.urls import reverse
from pytest_django import DjangoCaptureOnCommitCallbacks
from rest_framework.test import APIClient

from apps.users.tokens import email_change_token

from .factories import DEFAULT_PASSWORD

if TYPE_CHECKING:
    from rest_framework.response import _MonkeyPatchedResponse as ApiAnswer

ADA_NEW_EMAIL = "ada.lovelace@example.com"
CONFIRM_SUBJECT = "Bestätige deine neue E-Mail-Adresse für DABubble"
EMAIL_CHANGED_SUBJECT = "Deine DABubble-E-Mail-Adresse wurde geändert"
WRONG_PASSWORD = "Das Passwort ist falsch."
SAME_EMAIL = "Das ist bereits deine E-Mail-Adresse."


class EmailChangeRequests:
    def __init__(self, capture_on_commit_callbacks: DjangoCaptureOnCommitCallbacks) -> None:
        self.capture_on_commit_callbacks = capture_on_commit_callbacks

    def ask_for_link(self, browser: APIClient, **overrides: str) -> ApiAnswer:
        form = {"email": ADA_NEW_EMAIL, "password": DEFAULT_PASSWORD} | overrides
        with self.capture_on_commit_callbacks(execute=True):
            return browser.post(reverse("users:email-change"), form, format="json")

    def confirm(self, query: dict[str, str]) -> ApiAnswer:
        with self.capture_on_commit_callbacks(execute=True):
            return APIClient().post(reverse("users:email-change-confirm"), query, format="json")


def email_change_link_query() -> dict[str, str]:
    body = str(mail.outbox[-1].body)
    link = next(word for word in body.split() if "/confirm-email-change?" in word)
    query = parse_qs(urlsplit(link).query)
    return {"uid": query["uid"][0], "token": query["token"][0]}


def move_clock_of_email_change_links_to(moment: datetime, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(email_change_token, "_now", lambda: moment)
