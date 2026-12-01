import time
from http import HTTPStatus

import pytest
from django.conf import settings
from rest_framework.test import APIClient

from apps.users.models import User

from .fake_google import STRANGER_KEY_ID, FakeGoogle, query_of, signing_key
from .google_login import (
    come_back_from_google,
    frontend_query_of,
    location_of,
    log_in_with_google,
    start_google_login,
)
from .log_in import browser_without_csrf_cookie, current_user

pytestmark = pytest.mark.django_db

CANCELLED = {"error": "cancelled"}
FAILED = {"error": "failed"}
SUCCESS = {"result": "success"}
AN_HOUR_AGO = 3600


def is_logged_in(browser: APIClient) -> bool:
    return current_user(browser).status_code == HTTPStatus.OK


def state_sent_to_google(browser: APIClient) -> str:
    return google_request_of(browser)["state"]


def google_request_of(browser: APIClient) -> dict[str, str]:
    return query_of(location_of(start_google_login(browser)))


@pytest.mark.usefixtures("google")
def test_cancelling_at_google_goes_back_with_the_reason_cancelled() -> None:
    browser = browser_without_csrf_cookie()
    state = state_sent_to_google(browser)

    response = come_back_from_google(browser, {"error": "access_denied", "state": state})

    assert frontend_query_of(response) == CANCELLED
    assert not is_logged_in(browser)


@pytest.mark.usefixtures("google")
def test_any_other_error_from_google_fails() -> None:
    browser = browser_without_csrf_cookie()
    state = state_sent_to_google(browser)

    response = come_back_from_google(browser, {"error": "server_error", "state": state})

    assert frontend_query_of(response) == FAILED
    assert not is_logged_in(browser)


def test_answer_meant_for_another_browser_fails(google: FakeGoogle) -> None:
    attacker = browser_without_csrf_cookie()
    victim = browser_without_csrf_cookie()
    attackers_answer = google.consent(location_of(start_google_login(attacker)))

    response = come_back_from_google(victim, attackers_answer)

    assert frontend_query_of(response) == FAILED
    assert not is_logged_in(victim)
    assert not User.objects.exists()


@pytest.mark.usefixtures("google")
def test_coming_back_without_having_started_fails() -> None:
    browser = browser_without_csrf_cookie()

    response = come_back_from_google(browser, {"code": "code-0", "state": "made-up-state"})

    assert frontend_query_of(response) == FAILED
    assert not is_logged_in(browser)


def test_the_same_answer_from_google_works_only_once(google: FakeGoogle) -> None:
    browser = browser_without_csrf_cookie()
    answer = google.consent(location_of(start_google_login(browser)))
    come_back_from_google(browser, answer)

    response = come_back_from_google(browser, answer)

    assert frontend_query_of(response) == FAILED


def test_code_issued_for_another_login_is_refused_by_pkce(google: FakeGoogle) -> None:
    browser = browser_without_csrf_cookie()
    other_login = google.consent(location_of(start_google_login(browser_without_csrf_cookie())))
    own_state = state_sent_to_google(browser)

    response = come_back_from_google(browser, {"code": other_login["code"], "state": own_state})

    assert frontend_query_of(response) == FAILED
    assert not is_logged_in(browser)


@pytest.mark.parametrize(
    "id_token_changes",
    [
        {"nonce": "nonce-of-another-login"},
        {"iss": "https://evil.example.com"},
        {"aud": "client-id-of-another-app"},
        {"aud": "client-id-of-another-app", "azp": settings.GOOGLE_CLIENT_ID},
        {"exp": int(time.time()) - AN_HOUR_AGO, "iat": int(time.time()) - 2 * AN_HOUR_AGO},
    ],
    ids=[
        "nonce of another login",
        "not issued by Google",
        "issued for another app",
        "issued for another app on our behalf",
        "expired",
    ],
)
def test_untrustworthy_id_token_fails(
    google: FakeGoogle, id_token_changes: dict[str, object]
) -> None:
    google.id_token_changes = id_token_changes
    browser = browser_without_csrf_cookie()

    response = log_in_with_google(browser, google)

    assert frontend_query_of(response) == FAILED
    assert not is_logged_in(browser)
    assert not User.objects.exists()


def test_id_token_from_googles_issuer_without_https_is_accepted(google: FakeGoogle) -> None:
    google.id_token_changes = {"iss": "accounts.google.com"}

    response = log_in_with_google(browser_without_csrf_cookie(), google)

    assert frontend_query_of(response) == SUCCESS


def test_id_token_signed_with_a_key_google_does_not_publish_fails(google: FakeGoogle) -> None:
    google.signing_key = signing_key(STRANGER_KEY_ID)
    browser = browser_without_csrf_cookie()

    response = log_in_with_google(browser, google)

    assert frontend_query_of(response) == FAILED
    assert not is_logged_in(browser)


def test_answer_without_id_token_fails(google: FakeGoogle) -> None:
    google.sends_id_token = False
    browser = browser_without_csrf_cookie()

    response = log_in_with_google(browser, google)

    assert frontend_query_of(response) == FAILED
    assert not is_logged_in(browser)


def test_id_token_without_email_fails(google: FakeGoogle) -> None:
    del google.person["email"]
    browser = browser_without_csrf_cookie()

    response = log_in_with_google(browser, google)

    assert frontend_query_of(response) == FAILED
    assert not User.objects.exists()


def test_unreachable_google_fails(google: FakeGoogle) -> None:
    browser = browser_without_csrf_cookie()
    answer = google.consent(location_of(start_google_login(browser)))
    google.is_reachable = False

    response = come_back_from_google(browser, answer)

    assert frontend_query_of(response) == FAILED
    assert not is_logged_in(browser)


def test_server_error_at_google_fails(google: FakeGoogle) -> None:
    browser = browser_without_csrf_cookie()
    answer = google.consent(location_of(start_google_login(browser)))
    google.answers_with_server_error = True

    response = come_back_from_google(browser, answer)

    assert frontend_query_of(response) == FAILED
    assert not is_logged_in(browser)


def test_failed_login_is_logged_with_the_reason(
    google: FakeGoogle, caplog: pytest.LogCaptureFixture
) -> None:
    google.id_token_changes = {"aud": "client-id-of-another-app"}

    log_in_with_google(browser_without_csrf_cookie(), google)

    assert "Google login failed" in caplog.text
    assert "aud" in caplog.text
