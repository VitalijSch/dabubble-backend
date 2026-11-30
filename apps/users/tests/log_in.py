from typing import TYPE_CHECKING

from django.urls import reverse
from rest_framework.test import APIClient

from .factories import DEFAULT_PASSWORD

if TYPE_CHECKING:
    from rest_framework.response import _MonkeyPatchedResponse as ApiAnswer

ADA_EMAIL = "ada@example.com"
WRONG_CREDENTIALS = "E-Mail-Adresse oder Passwort ist falsch."
EMAIL_NOT_VERIFIED = (
    "Bitte bestätige zuerst deine E-Mail-Adresse. Den Link findest du in unserer E-Mail."
)
CSRF_CHECK_FAILED = "Deine Sitzung ist abgelaufen. Bitte lade die Seite neu und versuche es erneut."


def browser_without_csrf_cookie() -> APIClient:
    return APIClient(enforce_csrf_checks=True)


def browser_with_csrf_cookie() -> APIClient:
    browser = browser_without_csrf_cookie()
    fetch_csrf_cookie(browser)
    return browser


def fetch_csrf_cookie(browser: APIClient) -> ApiAnswer:
    return browser.get(reverse("users:csrf"))


def csrf_token_of(browser: APIClient) -> str:
    return browser.cookies["csrftoken"].value


def session_id_of(browser: APIClient) -> str:
    return browser.cookies["sessionid"].value


def login_form(**overrides: str) -> dict[str, str]:
    return {"email": ADA_EMAIL, "password": DEFAULT_PASSWORD} | overrides


def log_in(browser: APIClient, form: dict[str, str]) -> ApiAnswer:
    return browser.post(
        reverse("users:login"), form, format="json", headers=csrf_header_of(browser)
    )


def log_in_without_csrf_token(browser: APIClient, form: dict[str, str]) -> ApiAnswer:
    return browser.post(reverse("users:login"), form, format="json")


def log_in_as_guest(browser: APIClient) -> ApiAnswer:
    return browser.post(reverse("users:guest-login"), headers=csrf_header_of(browser))


def log_in_as_guest_without_csrf_token(browser: APIClient) -> ApiAnswer:
    return browser.post(reverse("users:guest-login"))


def log_out(browser: APIClient) -> ApiAnswer:
    return browser.post(reverse("users:logout"), headers=csrf_header_of(browser))


def log_out_without_csrf_token(browser: APIClient) -> ApiAnswer:
    return browser.post(reverse("users:logout"))


def csrf_header_of(browser: APIClient) -> dict[str, str]:
    if "csrftoken" not in browser.cookies:
        return {}
    return {"X-CSRFToken": csrf_token_of(browser)}


def current_user(browser: APIClient) -> ApiAnswer:
    return browser.get(reverse("users:me"))
