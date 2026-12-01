from typing import TYPE_CHECKING

from django.urls import reverse
from rest_framework.test import APIClient

from .fake_google import FakeGoogle, query_of

if TYPE_CHECKING:
    from rest_framework.response import _MonkeyPatchedResponse as ApiAnswer


def start_google_login(browser: APIClient) -> ApiAnswer:
    return browser.get(reverse("users:google-login"))


def come_back_from_google(browser: APIClient, google_answer: dict[str, str]) -> ApiAnswer:
    return browser.get(reverse("users:google-callback"), google_answer)


def log_in_with_google(browser: APIClient, google: FakeGoogle) -> ApiAnswer:
    return come_back_from_google(browser, google.consent(location_of(start_google_login(browser))))


def location_of(answer: ApiAnswer) -> str:
    return answer["Location"]


def frontend_query_of(answer: ApiAnswer) -> dict[str, str]:
    return query_of(location_of(answer))
