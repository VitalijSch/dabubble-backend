from django.utils import timezone
from factory.declarations import LazyFunction, Sequence
from factory.django import DjangoModelFactory, Password
from factory.faker import Faker

from apps.users.models import GUEST_EMAIL_DOMAIN, GUEST_NAME, DefaultAvatar, User

DEFAULT_PASSWORD = "test-password"
BOTH_ACCOUNTS = 2


class UserFactory(DjangoModelFactory[User]):
    class Meta:
        model = User

    email = Sequence(lambda n: f"user{n}@example.com")
    full_name = Faker("name")
    default_avatar = DefaultAvatar.AVATAR_1
    email_verified_at = LazyFunction(timezone.now)
    password = Password(DEFAULT_PASSWORD)


class GuestFactory(DjangoModelFactory[User]):
    class Meta:
        model = User

    email = Sequence(lambda n: f"guest-{n}@{GUEST_EMAIL_DOMAIN}")
    full_name = GUEST_NAME
    default_avatar = DefaultAvatar.AVATAR_0
    is_guest = True
    password = Password(None)


class GoogleUserFactory(DjangoModelFactory[User]):
    class Meta:
        model = User

    email = None
    google_sub = Sequence(lambda n: f"google-account-{n}")
    google_email = Sequence(lambda n: f"google-user{n}@example.com")
    full_name = Faker("name")
    default_avatar = DefaultAvatar.AVATAR_0
    email_verified_at = LazyFunction(timezone.now)
    password = Password(None)
