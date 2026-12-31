from http import HTTPStatus

import pytest
from pytest_django.fixtures import Settings
from rest_framework.test import APIClient

from apps.friends.tests.live_updates import CommitCatcher
from apps.notifications.tests.connections import REDIS_IS_DOWN, UNREACHABLE_CHANNEL_LAYERS

from .factories import UserFactory
from .log_in import (
    ADA_EMAIL,
    CSRF_CHECK_FAILED,
    browser_with_csrf_cookie,
    current_user,
    log_in,
    log_out,
    log_out_without_csrf_token,
    login_form,
)

pytestmark = pytest.mark.django_db


@pytest.fixture
def logged_in_browser() -> APIClient:
    UserFactory.create(email=ADA_EMAIL)
    browser = browser_with_csrf_cookie()
    log_in(browser, login_form())
    return browser


def test_logout_ends_the_session(logged_in_browser: APIClient) -> None:
    response = log_out(logged_in_browser)

    assert response.status_code == HTTPStatus.NO_CONTENT
    assert current_user(logged_in_browser).status_code == HTTPStatus.FORBIDDEN


def test_logout_when_not_logged_in_still_succeeds() -> None:
    response = log_out(browser_with_csrf_cookie())

    assert response.status_code == HTTPStatus.NO_CONTENT


def test_logout_without_csrf_token_is_refused(logged_in_browser: APIClient) -> None:
    response = log_out_without_csrf_token(logged_in_browser)

    assert response.status_code == HTTPStatus.FORBIDDEN
    assert response.json() == {"detail": CSRF_CHECK_FAILED}
    assert current_user(logged_in_browser).status_code == HTTPStatus.OK


@pytest.fixture
def redis_is_down(settings: Settings) -> None:
    settings.CHANNEL_LAYERS = UNREACHABLE_CHANNEL_LAYERS


@pytest.mark.usefixtures("redis_is_down")
def test_logout_works_even_when_live_updates_cannot_be_delivered(
    logged_in_browser: APIClient,
    caplog: pytest.LogCaptureFixture,
    django_capture_on_commit_callbacks: CommitCatcher,
) -> None:
    with django_capture_on_commit_callbacks(execute=True):
        response = log_out(logged_in_browser)

    assert response.status_code == HTTPStatus.NO_CONTENT
    assert current_user(logged_in_browser).status_code == HTTPStatus.FORBIDDEN
    assert REDIS_IS_DOWN in caplog.text
