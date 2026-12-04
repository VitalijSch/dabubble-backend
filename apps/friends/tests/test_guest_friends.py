import pytest
from django.urls import reverse

from apps.users.services.demo_users import DEMO_PEOPLE, find_or_create_demo_users
from apps.users.tests.log_in import browser_with_csrf_cookie, log_in_as_guest

pytestmark = pytest.mark.django_db


def test_new_guest_sees_the_demo_users_in_their_friends_list() -> None:
    find_or_create_demo_users()
    browser = browser_with_csrf_cookie()
    log_in_as_guest(browser)

    friends = browser.get(reverse("friends:friends")).json()["results"]

    assert sorted(friend["full_name"] for friend in friends) == sorted(
        person.full_name for person in DEMO_PEOPLE
    )


def test_logging_in_as_the_same_guest_again_keeps_one_friendship_per_demo_user() -> None:
    find_or_create_demo_users()
    browser = browser_with_csrf_cookie()
    log_in_as_guest(browser)
    log_in_as_guest(browser)

    friends = browser.get(reverse("friends:friends")).json()["results"]

    assert len(friends) == len(DEMO_PEOPLE)
