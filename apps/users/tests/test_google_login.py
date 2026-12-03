from http import HTTPStatus

import pytest
from pytest_django.fixtures import Settings
from rest_framework.throttling import ScopedRateThrottle

from apps.users import google as google_client
from apps.users.models import FULL_NAME_MAX_LENGTH, User

from .factories import BOTH_ACCOUNTS, GoogleUserFactory, UserFactory
from .fake_google import ADA_GOOGLE_NAME, ADA_GOOGLE_SUB, FakeGoogle, query_of
from .google_login import (
    come_back_from_google,
    frontend_query_of,
    location_of,
    log_in_with_google,
    start_google_login,
)
from .log_in import (
    ADA_EMAIL,
    browser_with_csrf_cookie,
    browser_without_csrf_cookie,
    current_user,
    log_in_as_guest,
    session_id_of,
)

pytestmark = pytest.mark.django_db

SUCCESS = {"result": "success"}
EMAIL_NOT_VERIFIED = {"error": "emailNotVerified"}
FAILED = {"error": "failed"}
TOO_MANY_REQUESTS = {"error": "tooManyRequests"}


@pytest.mark.usefixtures("google")
def test_starting_sends_the_browser_to_google_with_pkce_state_and_nonce() -> None:
    response = start_google_login(browser_without_csrf_cookie())

    request_to_google = query_of(location_of(response))
    assert response.status_code == HTTPStatus.FOUND
    assert location_of(response).startswith(google_client.AUTHORIZATION_URL)
    assert request_to_google["response_type"] == "code"
    assert request_to_google["scope"] == "openid email profile"
    assert request_to_google["redirect_uri"] == "http://testserver/api/v1/auth/google/callback/"
    assert request_to_google["code_challenge_method"] == "S256"
    assert {"client_id", "state", "nonce", "code_challenge"} <= request_to_google.keys()


def test_new_google_user_gets_an_active_verified_account_without_password(
    google: FakeGoogle,
) -> None:
    browser = browser_without_csrf_cookie()

    log_in_with_google(browser, google)

    user = User.objects.get(google_sub=ADA_GOOGLE_SUB)
    assert user.google_email == ADA_EMAIL
    assert user.full_name == ADA_GOOGLE_NAME
    assert user.is_active
    assert user.email_verified_at is not None
    assert not user.has_usable_password()
    assert current_user(browser).json()["id"] == user.pk


def test_successful_login_goes_back_to_the_frontend_without_any_personal_data(
    google: FakeGoogle, settings: Settings
) -> None:
    settings.FRONTEND_URL = "https://app.example.com"

    response = log_in_with_google(browser_without_csrf_cookie(), google)

    assert response.status_code == HTTPStatus.FOUND
    assert location_of(response) == "https://app.example.com/login/google?result=success"


def test_failed_login_goes_back_to_the_frontend_with_only_the_reason(
    google: FakeGoogle, settings: Settings
) -> None:
    settings.FRONTEND_URL = "https://app.example.com"
    google.person["email_verified"] = False

    response = log_in_with_google(browser_without_csrf_cookie(), google)

    assert location_of(response) == "https://app.example.com/login/google?error=emailNotVerified"


def test_returning_google_user_is_found_by_google_id_even_after_changing_the_email(
    google: FakeGoogle,
) -> None:
    ada = GoogleUserFactory.create(google_sub=ADA_GOOGLE_SUB, google_email="ada.old@example.com")
    browser = browser_without_csrf_cookie()

    response = log_in_with_google(browser, google)

    ada.refresh_from_db()
    assert frontend_query_of(response) == SUCCESS
    assert current_user(browser).json()["id"] == ada.pk
    assert ada.google_email == ADA_EMAIL
    assert User.objects.count() == 1


def test_google_login_with_the_email_of_an_email_account_creates_a_separate_account(
    google: FakeGoogle,
) -> None:
    ada = UserFactory.create(email=ADA_EMAIL)
    browser = browser_without_csrf_cookie()

    response = log_in_with_google(browser, google)

    assert frontend_query_of(response) == SUCCESS
    assert current_user(browser).json()["id"] != ada.pk
    assert current_user(browser).json()["email"] == ADA_EMAIL
    assert User.objects.count() == BOTH_ACCOUNTS


def test_email_account_with_the_same_email_stays_untouched_by_a_google_login(
    google: FakeGoogle,
) -> None:
    ada = UserFactory.create(email=ADA_EMAIL, full_name="Ada from the sign-up")

    log_in_with_google(browser_without_csrf_cookie(), google)

    ada.refresh_from_db()
    assert ada.google_sub == ""
    assert ada.full_name == "Ada from the sign-up"
    assert ada.has_usable_password()


def test_google_user_with_an_unverified_email_gets_no_account(google: FakeGoogle) -> None:
    google.person["email_verified"] = False

    response = log_in_with_google(browser_without_csrf_cookie(), google)

    assert frontend_query_of(response) == EMAIL_NOT_VERIFIED
    assert not User.objects.exists()


def test_google_email_is_stored_in_lower_case(google: FakeGoogle) -> None:
    google.person["email"] = "Ada@Example.com"

    user = log_in_with_google_as_ada(google)

    assert user.google_email == ADA_EMAIL


def test_unfinished_sign_up_with_the_same_email_keeps_waiting_for_its_verification(
    google: FakeGoogle,
) -> None:
    unfinished = UserFactory.create(email=ADA_EMAIL, is_active=False, email_verified_at=None)

    log_in_with_google_as_ada(google)

    unfinished.refresh_from_db()
    assert not unfinished.is_active
    assert unfinished.email_verified_at is None
    assert unfinished.has_usable_password()


def test_deactivated_google_account_cannot_log_in_with_google(google: FakeGoogle) -> None:
    GoogleUserFactory.create(google_sub=ADA_GOOGLE_SUB, is_active=False)
    browser = browser_without_csrf_cookie()

    response = log_in_with_google(browser, google)

    assert frontend_query_of(response) == FAILED
    assert current_user(browser).status_code == HTTPStatus.FORBIDDEN


def test_deactivated_email_account_with_the_same_email_does_not_block_the_google_login(
    google: FakeGoogle,
) -> None:
    UserFactory.create(email=ADA_EMAIL, is_active=False)

    response = log_in_with_google(browser_without_csrf_cookie(), google)

    assert frontend_query_of(response) == SUCCESS


def test_other_google_account_with_the_same_email_gets_its_own_account(
    google: FakeGoogle,
) -> None:
    other = GoogleUserFactory.create(google_sub="another-google-account", google_email=ADA_EMAIL)

    user = log_in_with_google_as_ada(google)

    assert user.pk != other.pk
    assert User.objects.count() == BOTH_ACCOUNTS


def test_google_login_ends_a_guest_session_without_linking_the_guest(google: FakeGoogle) -> None:
    browser = browser_with_csrf_cookie()
    guest_id = log_in_as_guest(browser).json()["id"]

    log_in_with_google(browser, google)

    guest = User.objects.get(pk=guest_id)
    assert guest.google_sub == ""
    assert current_user(browser).json()["is_guest"] is False
    assert current_user(browser).json()["id"] != guest_id


def test_google_login_starts_a_new_session(google: FakeGoogle) -> None:
    browser = browser_without_csrf_cookie()
    consent = google.consent(location_of(start_google_login(browser)))
    session_id_before_login = session_id_of(browser)

    come_back_from_google(browser, consent)

    assert session_id_of(browser) != session_id_before_login


def test_name_falls_back_to_the_start_of_the_email_when_google_has_none(
    google: FakeGoogle,
) -> None:
    del google.person["name"]

    log_in_with_google(browser_without_csrf_cookie(), google)

    assert User.objects.get(google_sub=ADA_GOOGLE_SUB).full_name == "ada"


def test_long_google_name_is_cut_to_the_longest_name_allowed(google: FakeGoogle) -> None:
    google.person["name"] = "A" * (FULL_NAME_MAX_LENGTH + 1)

    log_in_with_google(browser_without_csrf_cookie(), google)

    assert User.objects.get(google_sub=ADA_GOOGLE_SUB).full_name == "A" * FULL_NAME_MAX_LENGTH


def test_google_login_is_rate_limited_per_ip_address_across_both_steps(
    google: FakeGoogle, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ScopedRateThrottle, "THROTTLE_RATES", {"google_login": "2/hour"})

    first_login = log_in_with_google(browser_without_csrf_cookie(), google)
    next_start = start_google_login(browser_without_csrf_cookie())

    assert frontend_query_of(first_login) == SUCCESS
    assert next_start.status_code == HTTPStatus.FOUND
    assert frontend_query_of(next_start) == TOO_MANY_REQUESTS


def log_in_with_google_as_ada(google: FakeGoogle) -> User:
    response = log_in_with_google(browser_without_csrf_cookie(), google)
    assert frontend_query_of(response) == SUCCESS
    return User.objects.get(google_sub=ADA_GOOGLE_SUB)
