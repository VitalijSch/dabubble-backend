from dataclasses import dataclass

from django.utils import timezone

from apps.users.models import DefaultAvatar, User

DEMO_EMAIL_DOMAIN = "demo.invalid"


@dataclass(frozen=True)
class DemoPerson:
    full_name: str
    default_avatar: DefaultAvatar


DEMO_PEOPLE = (
    DemoPerson("Sofia Weber", DefaultAvatar.AVATAR_1),
    DemoPerson("Noah Fischer", DefaultAvatar.AVATAR_2),
    DemoPerson("Lena Schulz", DefaultAvatar.AVATAR_3),
    DemoPerson("Elias Wagner", DefaultAvatar.AVATAR_4),
    DemoPerson("Mia Becker", DefaultAvatar.AVATAR_5),
    DemoPerson("Jonas Hoffmann", DefaultAvatar.AVATAR_6),
)


def find_or_create_demo_users() -> list[User]:
    return [
        find_or_create_demo_user(number, person)
        for number, person in enumerate(DEMO_PEOPLE, start=1)
    ]


def find_or_create_demo_user(number: int, person: DemoPerson) -> User:
    email = f"demo-{number}@{DEMO_EMAIL_DOMAIN}"
    existing = User.objects.filter(email=email).first()
    if existing is not None:
        return existing
    return User.objects.create_user(
        email,
        full_name=person.full_name,
        default_avatar=person.default_avatar,
        email_verified_at=timezone.now(),
        is_demo=True,
    )
