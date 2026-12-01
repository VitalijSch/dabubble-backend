import pytest
import requests
from pytest_django import DjangoCaptureOnCommitCallbacks

from .fake_google import FakeGoogle
from .sign_up import SignUpRequests


@pytest.fixture
def sign_up(django_capture_on_commit_callbacks: DjangoCaptureOnCommitCallbacks) -> SignUpRequests:
    return SignUpRequests(django_capture_on_commit_callbacks)


@pytest.fixture
def google(monkeypatch: pytest.MonkeyPatch) -> FakeGoogle:
    fake_google = FakeGoogle()
    monkeypatch.setattr(requests.Session, "send", fake_google.answer)
    return fake_google
