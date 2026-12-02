from http import HTTPStatus
from urllib.parse import urlsplit

import requests
from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile, UploadedFile

from .serializers import AvatarSerializer

PICTURE_SCHEME = "https"
PICTURE_HOST_SUFFIX = ".googleusercontent.com"
PICTURE_EXTENSIONS = {"image/jpeg": "jpg", "image/png": "png", "image/webp": "webp"}
DOWNLOAD_CHUNK_BYTES = 64 * 1024
PICTURE_TIMEOUT_SECONDS = 3


class GooglePictureUnusableError(Exception):
    pass


def checked_picture(url: str) -> UploadedFile[bytes]:
    checked = AvatarSerializer(data={"avatar": downloaded_picture(url)})
    if not checked.is_valid():
        raise GooglePictureUnusableError(f"Google's picture is no usable avatar: {checked.errors}")
    avatar: UploadedFile[bytes] = checked.validated_data["avatar"]
    return avatar


def downloaded_picture(url: str) -> SimpleUploadedFile:
    if not is_on_google_picture_host(url):
        raise GooglePictureUnusableError("The picture is not on Google's picture host.")
    try:
        return picture_from(url)
    except requests.RequestException as error:
        raise GooglePictureUnusableError(
            f"Google's picture could not be downloaded: {error!r}"
        ) from error


def is_on_google_picture_host(url: str) -> bool:
    address = urlsplit(url)
    host = address.hostname or ""
    return address.scheme == PICTURE_SCHEME and host.endswith(PICTURE_HOST_SUFFIX)


def picture_from(url: str) -> SimpleUploadedFile:
    with requests.get(
        url, timeout=PICTURE_TIMEOUT_SECONDS, stream=True, allow_redirects=False
    ) as answer:
        if answer.status_code != HTTPStatus.OK:
            raise GooglePictureUnusableError(
                f"Google answered the picture download with status {answer.status_code}."
            )
        media_type = media_type_of(answer)
        return SimpleUploadedFile(
            f"google.{extension_of(media_type)}",
            first_bytes_of(answer, settings.AVATAR_MAX_UPLOAD_SIZE + 1),
            content_type=media_type,
        )


def media_type_of(answer: requests.Response) -> str:
    content_type, _, _ = answer.headers.get("Content-Type", "").partition(";")
    return content_type.strip().lower()


def extension_of(media_type: str) -> str:
    if media_type not in PICTURE_EXTENSIONS:
        raise GooglePictureUnusableError(f"Google's picture has the type {media_type!r}.")
    return PICTURE_EXTENSIONS[media_type]


def first_bytes_of(answer: requests.Response, byte_count: int) -> bytes:
    body = bytearray()
    for chunk in answer.iter_content(DOWNLOAD_CHUNK_BYTES):
        body += chunk
        if len(body) >= byte_count:
            break
    return bytes(body[:byte_count])
