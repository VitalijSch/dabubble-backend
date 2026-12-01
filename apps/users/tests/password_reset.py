from datetime import datetime
from http import HTTPStatus
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urlsplit

import pytest
from django.core import mail
from django.urls import reverse
from pytest_django import DjangoCaptureOnCommitCallbacks
from rest_framework.test import APIClient

from apps.users.tokens import password_reset_token

from .log_in import browser_with_csrf_cookie, csrf_header_of, log_in, login_form

if TYPE_CHECKING:
    from rest_framework.response import _MonkeyPatchedResponse as ApiAnswer

NEW_PASSWORD = "n3w-staple-lighthouse"
RESET_SUBJECT = "Setze dein DABubble-Passwort zurück"
GOOGLE_HINT_SUBJECT = "Du meldest dich bei DABubble mit Google an"
PASSWORD_CHANGED_SUBJECT = "Dein DABubble-Passwort wurde geändert"
VERIFY_SUBJECT = "Bestätige deine E-Mail-Adresse für DABubble"


class PasswordResetRequests:
    def __init__(self, capture_on_commit_callbacks: DjangoCaptureOnCommitCallbacks) -> None:
        self.capture_on_commit_callbacks = capture_on_commit_callbacks

    def ask_for_link(self, browser: APIClient, email: str) -> ApiAnswer:
        return post_with_csrf_header(browser, "users:password-reset", {"email": email})

    def check_link(self, browser: APIClient, query: dict[str, str]) -> ApiAnswer:
        return browser.post(reverse("users:password-reset-check"), query, format="json")

    def set_new_password(
        self, browser: APIClient, query: dict[str, str], new_password: str = NEW_PASSWORD
    ) -> ApiAnswer:
        form = query | {"new_password": new_password}
        with self.capture_on_commit_callbacks(execute=True):
            return post_with_csrf_header(browser, "users:password-reset-confirm", form)


def post_with_csrf_header(browser: APIClient, route: str, form: dict[str, str]) -> ApiAnswer:
    return browser.post(reverse(route), form, format="json", headers=csrf_header_of(browser))


def subjects_sent_to(email: str) -> list[str]:
    return [str(message.subject) for message in mail.outbox if email in message.to]


def reset_link() -> str:
    body = str(mail.outbox[-1].body)
    return next(word for word in body.split() if "/reset-password?" in word)


def reset_link_query() -> dict[str, str]:
    query = parse_qs(urlsplit(reset_link()).query)
    return {"uid": query["uid"][0], "token": query["token"][0]}


def move_clock_of_reset_links_to(moment: datetime, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(password_reset_token, "_now", lambda: moment)


def can_log_in_with(password: str) -> bool:
    answer = log_in(browser_with_csrf_cookie(), login_form(password=password))
    return answer.status_code == HTTPStatus.OK
