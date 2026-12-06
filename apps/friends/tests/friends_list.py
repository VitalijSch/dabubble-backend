from typing import TYPE_CHECKING

from django.urls import reverse
from rest_framework.test import APIClient

if TYPE_CHECKING:
    from rest_framework.response import _MonkeyPatchedResponse as ApiAnswer


def friends_of(browser: APIClient) -> ApiAnswer:
    return browser.get(reverse("friends:friends"))


def people_besides_you(answer: ApiAnswer) -> list[dict[str, object]]:
    return [person for person in answer.json()["results"] if person["is_you"] is False]
