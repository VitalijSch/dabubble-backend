import pytest
import requests
from pytest_django import DjangoCaptureOnCommitCallbacks

from .email_change import EmailChangeRequests
from .factories import UserFactory
from .fake_google import FakeGoogle
from .log_in import ADA_EMAIL, browser_with_csrf_cookie
from .password_reset import PasswordResetRequests, reset_link_query
from .profile import ProfileRequests
from .sign_up import SignUpRequests


@pytest.fixture
def sign_up(django_capture_on_commit_callbacks: DjangoCaptureOnCommitCallbacks) -> SignUpRequests:
    return SignUpRequests(django_capture_on_commit_callbacks)


@pytest.fixture
def google(monkeypatch: pytest.MonkeyPatch) -> FakeGoogle:
    fake_google = FakeGoogle()
    monkeypatch.setattr(requests.Session, "send", fake_google.answer)
    return fake_google


@pytest.fixture
def password_reset(
    django_capture_on_commit_callbacks: DjangoCaptureOnCommitCallbacks,
) -> PasswordResetRequests:
    return PasswordResetRequests(django_capture_on_commit_callbacks)


@pytest.fixture
def ada_reset_link(password_reset: PasswordResetRequests) -> dict[str, str]:
    UserFactory.create(email=ADA_EMAIL, full_name="Ada Lovelace")
    password_reset.ask_for_link(browser_with_csrf_cookie(), ADA_EMAIL)
    return reset_link_query()


@pytest.fixture
def profile(django_capture_on_commit_callbacks: DjangoCaptureOnCommitCallbacks) -> ProfileRequests:
    return ProfileRequests(django_capture_on_commit_callbacks)


@pytest.fixture
def email_change(
    django_capture_on_commit_callbacks: DjangoCaptureOnCommitCallbacks,
) -> EmailChangeRequests:
    return EmailChangeRequests(django_capture_on_commit_callbacks)
