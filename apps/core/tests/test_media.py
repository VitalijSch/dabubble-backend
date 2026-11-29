import importlib
from collections.abc import Iterator
from http import HTTPStatus
from pathlib import Path

import pytest
from django.http import FileResponse
from django.test import Client
from django.urls import clear_url_caches
from pytest_django.fixtures import Settings

import config.urls


def reload_urls() -> None:
    importlib.reload(config.urls)
    clear_url_caches()


@pytest.fixture
def uploaded_file_url(settings: Settings, tmp_path: Path) -> str:
    settings.MEDIA_ROOT = tmp_path
    (tmp_path / "avatars").mkdir()
    (tmp_path / "avatars" / "x.png").write_bytes(b"png-bytes")
    return "/media/avatars/x.png"


@pytest.fixture(autouse=True)
def _restore_urls() -> Iterator[None]:
    yield
    reload_urls()


def test_dev_server_serves_uploaded_files(settings: Settings, uploaded_file_url: str) -> None:
    settings.DEBUG = True
    reload_urls()

    response = Client().get(uploaded_file_url)

    assert response.status_code == HTTPStatus.OK
    assert isinstance(response, FileResponse)
    assert b"".join(response.streaming_content) == b"png-bytes"


def test_uploaded_files_are_not_served_without_debug(
    settings: Settings, uploaded_file_url: str
) -> None:
    settings.DEBUG = False
    reload_urls()

    response = Client().get(uploaded_file_url)

    assert response.status_code == HTTPStatus.NOT_FOUND
