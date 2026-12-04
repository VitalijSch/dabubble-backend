from typing import TYPE_CHECKING

from django.urls import reverse
from rest_framework.test import APIClient

if TYPE_CHECKING:
    from rest_framework.response import _MonkeyPatchedResponse as ApiAnswer

GRACE_EMAIL = "grace@example.com"


def send_invitation(browser: APIClient, email: str = GRACE_EMAIL) -> ApiAnswer:
    return browser.post(reverse("friends:invitations"), {"email": email}, format="json")


def email_errors_of(answer: ApiAnswer) -> list[str]:
    errors: list[str] = answer.json()["email"]
    return errors


def received_invitations_of(browser: APIClient) -> ApiAnswer:
    return browser.get(reverse("friends:received-invitations"))


def sent_invitations_of(browser: APIClient) -> ApiAnswer:
    return browser.get(reverse("friends:sent-invitations"))


def people_in(answer: ApiAnswer) -> list[int]:
    return [invitation["person"]["id"] for invitation in answer.json()["results"]]


def accept_invitation(browser: APIClient, invitation_id: int) -> ApiAnswer:
    url = reverse("friends:accept-invitation", kwargs={"invitation_id": invitation_id})
    return browser.post(url)


def decline_or_withdraw(browser: APIClient, invitation_id: int) -> ApiAnswer:
    url = reverse("friends:invitation", kwargs={"invitation_id": invitation_id})
    return browser.delete(url)
