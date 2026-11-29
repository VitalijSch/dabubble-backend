import pytest
from pytest_django import DjangoCaptureOnCommitCallbacks

from .sign_up import SignUpRequests


@pytest.fixture
def sign_up(django_capture_on_commit_callbacks: DjangoCaptureOnCommitCallbacks) -> SignUpRequests:
    return SignUpRequests(django_capture_on_commit_callbacks)
